package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/gabriel-vasile/ownscale/auth/oidcprovider"
	"github.com/gabriel-vasile/ownscale/auth/passkey"
	"github.com/gabriel-vasile/ownscale/backup"
	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
	"github.com/gabriel-vasile/ownscale/docsite"
	"github.com/gabriel-vasile/ownscale/funnelproxy"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/orgs"
	"github.com/gabriel-vasile/ownscale/utils"
	"github.com/go-webauthn/webauthn/webauthn"
)

// headscaleClients reaches organizations' headscale instances. Implemented
// by *orgs.Service.
type headscaleClients interface {
	// Ensure returns the client, starting the instance first if needed.
	Ensure(ctx context.Context, subdomain string) (*hscl.Client, error)
}

type Handlers struct {
	queries         *db.TxQueries
	orgs            *orgs.Service
	hs              headscaleClients
	baseDomain      string
	contentDomain   string
	development     bool
	noIndex         bool
	oidc            *oidcprovider.Storage
	logger          *slog.Logger
	funnel          *funnelproxy.Pool
	docs            http.Handler
	landing         http.Handler
	webauthn        *webauthn.WebAuthn
	passkeySessions *passkeyCeremonyStore
	authProviders   authProvidersStatus
}

// authProvidersStatus reports which upstream login providers are
// configured, so the login page can render each button accordingly (see
// AuthProviders).
type authProvidersStatus struct {
	OIDC      bool `json:"oidc"`
	Google    bool `json:"google"`
	Microsoft bool `json:"microsoft"`
	GitHub    bool `json:"github"`
	Passkey   bool `json:"passkey"`
}

// New builds the Handlers, wiring queries and cfg into the orgs.Service
// that manages in-process headscale instances. cfg.DataDir is also used by
// the funnel proxy's per-organization tsnet.Server instances (see
// funnelproxy.NewPool); pass "" in tests that never exercise funnel
// routing. backups replicates organizations' headscale databases and may be
// nil. Returns an error if the WebAuthn relying party cannot be configured.
func New(
	queries *db.TxQueries,
	cfg *config.Config,
	oidc *oidcprovider.Storage,
	logger *slog.Logger,
	backups *backup.Replicator) (_ *Handlers, err error) {
	defer derrors.Wrap(&err, "handlers.New(%q)", cfg.BaseDomain)

	baseDomain := cfg.BaseDomain

	issuer := ""
	if oidc != nil {
		issuer = oidc.Issuer()
	}
	orgSvc, err := orgs.NewService(queries, cfg, issuer, logger, backups)
	if err != nil {
		return nil, err
	}

	// The console is served on console.baseDomain (per-org subdomains are
	// only used for headscale/tailnet traffic, not this admin UI), so one
	// static WebAuthn Relying Party ID/origin covers every organization.
	// Fall back to localhost for tests/dev that run without a configured
	// baseDomain; WebAuthn permits http://localhost as a secure context.
	rpID, rpOrigin := "", ""
	if baseDomain != "" {
		rpID = orgs.ConsoleDomain(baseDomain)
		rpOrigin = "https://" + rpID
	} else {
		rpID, rpOrigin = "localhost", "http://localhost"
	}
	wa, err := passkey.New(rpID, "Ownscale", rpOrigin)
	if err != nil {
		return nil, err
	}

	h := &Handlers{
		queries:         queries,
		baseDomain:      baseDomain,
		contentDomain:   cfg.ContentDomain,
		development:     cfg.Development,
		noIndex:         cfg.NoIndex,
		oidc:            oidc,
		logger:          logger,
		orgs:            orgSvc,
		hs:              orgSvc,
		funnel:          funnelproxy.NewPool(queries, orgSvc, cfg, logger),
		docs:            docsite.Handler(baseDomain, cfg.Development),
		landing:         docsite.LandingHandler(baseDomain, cfg.ContentDomain),
		webauthn:        wa,
		passkeySessions: newPasskeyCeremonyStore(),
		authProviders: authProvidersStatus{
			OIDC:      cfg.Auth.UpstreamOIDC.Enabled(),
			Google:    cfg.Auth.Google.Enabled(),
			Microsoft: cfg.Auth.Microsoft.Enabled(),
			GitHub:    cfg.Auth.GitHub.Enabled(),
			Passkey:   cfg.Auth.Passkey.Enabled(),
		},
	}
	orgSvc.OnSleep(h.funnel.Evict)
	return h, nil
}

// Close releases resources held by Handlers across the process's
// lifetime, stopping every organization's headscale. Intended to be called
// once, at process shutdown.
func (h *Handlers) Close(ctx context.Context) error {
	h.funnel.Close()
	return h.orgs.Close(ctx)
}

// Domains returns the base and content domains requests are routed by.
func (h *Handlers) Domains() (baseDomain, contentDomain string) {
	return h.baseDomain, h.contentDomain
}

// DeleteOrganization deletes the organization with subdomain like the
// console does when its last member leaves. It returns sql.ErrNoRows if
// there is no such organization.
func (h *Handlers) DeleteOrganization(ctx context.Context, subdomain string) (err error) {
	defer derrors.Wrap(&err, "h.DeleteOrganization(%q)", subdomain)

	org, err := h.queries.GetOrganizationBySubdomain(ctx, subdomain)
	if err != nil {
		return err
	}
	return h.orgs.ForOrg(org).Delete(ctx)
}

// Development reports whether ownscale runs in development mode.
func (h *Handlers) Development() bool { return h.development }

// NoIndex reports whether ownscale's sites ask search engines not to index
// them.
func (h *Handlers) NoIndex() bool { return h.noIndex }

// ServeFunnel serves r, sent to the funnel label of the organization at
// subdomain, through the funnel proxy.
func (h *Handlers) ServeFunnel(w http.ResponseWriter, r *http.Request, label, subdomain string) {
	h.funnel.ServeHTTP(w, r, label, subdomain)
}

// ServeDocs serves the docs site.
func (h *Handlers) ServeDocs(w http.ResponseWriter, r *http.Request) {
	h.docs.ServeHTTP(w, r)
}

// ServeLanding serves the content domain's landing page.
func (h *Handlers) ServeLanding(w http.ResponseWriter, r *http.Request) {
	h.landing.ServeHTTP(w, r)
}

// AllowClient returns orgs.ErrClientLimit if the client in ctx uses too many
// organizations (see orgs.Service.AllowClient).
func (h *Handlers) AllowClient(ctx context.Context, subdomain string) error {
	return h.orgs.AllowClient(ctx, subdomain)
}

// DialOrg connects to subdomain's in-process headscale instance.
func (h *Handlers) DialOrg(ctx context.Context, subdomain string) (net.Conn, error) {
	return h.orgs.DialOrg(ctx, subdomain)
}

// Start backs up organizations' databases, then runs
// background work, such as putting idle organizations to sleep, until ctx
// is done. It doesn't wait for the background work.
func (h *Handlers) Start(ctx context.Context) {
	if err := h.orgs.BackUpAll(ctx); err != nil {
		h.logger.Error("back up organization databases", "error", err)
	}
	go h.orgs.RunSleeper(ctx)
	go h.orgs.RunDERPMapUpdater(ctx)
}

// writeJSON encodes v as the JSON response body with the given status code.
func (h *Handlers) writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if v == nil {
		return
	}
	if err := json.NewEncoder(w).Encode(v); err != nil {
		h.logger.Error("encode json response", "error", err)
	}
}

// decodeJSONBody decodes r's JSON body into v, writing a 400 (or 413 for an
// oversized body) response and returning false on failure.
func (h *Handlers) decodeJSONBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			h.writeError(w, r, errorf(http.StatusRequestEntityTooLarge, "request body too large"))
			return false
		}
		h.writeError(w, r, errorf(http.StatusBadRequest, "invalid request body"))
		return false
	}
	return true
}

func (h *Handlers) decodeJSONBodyOptional(r *http.Request, v any) error {
	if r.Body == nil {
		return nil
	}
	err := json.NewDecoder(r.Body).Decode(v)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

type organizationResponse struct {
	Domain    string    `json:"Domain"`
	CreatedAt time.Time `json:"CreatedAt"`
	// Status is update_pending while a settings save restarts the
	// organization's headscale, sleeping when it was stopped while unused,
	// and unavailable when it failed to start, stopped, or lost its database.
	Status string `json:"Status" enum:"active,update_pending,sleeping,unavailable"`
}

func (h *Handlers) toOrganizationResponse(org sqlcgen.Organization) organizationResponse {
	return organizationResponse{
		Domain:    org.Subdomain + "." + h.baseDomain,
		CreatedAt: org.CreatedAt,
		Status:    h.orgs.Status(org.Subdomain),
	}
}

// sessionUser is the signed-in user, as the console shows them.
type sessionUser struct {
	ID             string    `json:"ID"`
	OrganizationID string    `json:"OrganizationID"`
	Provider       string    `json:"Provider"`
	ProviderUserID string    `json:"ProviderUserID"`
	Email          string    `json:"Email"`
	Name           string    `json:"Name"`
	AvatarURL      string    `json:"AvatarUrl"`
	CreatedAt      time.Time `json:"CreatedAt"`
	UpdatedAt      time.Time `json:"UpdatedAt"`
	Role           string    `json:"Role" enum:"owner,admin,network_admin,it_admin,auditor,member"`
}

// session is the signed-in user and their organization.
type session struct {
	User         sessionUser          `json:"user"`
	Organization organizationResponse `json:"organization"`
	// Version is the server's version.
	Version string `json:"version"`
}

type sessionOutput struct{ Body session }

func (h *Handlers) getSession(ctx context.Context, _ *struct{}) (*sessionOutput, error) {
	ctx, user, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	return &sessionOutput{Body: session{
		User: sessionUser{
			ID:             user.ID,
			OrganizationID: user.OrganizationID,
			Provider:       user.Provider,
			ProviderUserID: user.ProviderUserID,
			Email:          user.Email,
			Name:           user.Name,
			AvatarURL:      user.AvatarUrl,
			CreatedAt:      user.CreatedAt,
			UpdatedAt:      user.UpdatedAt,
			Role:           user.Role,
		},
		Organization: h.toOrganizationResponse(org),
		Version:      utils.Version,
	}}, nil
}
