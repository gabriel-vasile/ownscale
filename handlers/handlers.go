package handlers

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/elimity-com/scim"

	"github.com/gabriel-vasile/ownscale/auth"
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
	Ensure(ctx context.Context, orgID string) (*hscl.Client, error)
	// WithClient is Ensure for several calls that no rename, restart or
	// deletion of the organization may come between.
	WithClient(ctx context.Context, orgID string, f func(*hscl.Client) error) error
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
	passkeySessions *onetimeStore[passkeyCeremony]
	pendingSignUps  *onetimeStore[pendingSignUp]
	authProviders   authProvidersStatus
	// logOutLocks holds a lock per organization ID, see lockLogOuts.
	logOutLocks utils.Map[string, *sync.Mutex]
	scimServer  scim.Server
}

// authProvidersStatus reports which upstream login providers are
// configured, so the login page can render each button accordingly (see
// AuthProviders).
type authProvidersStatus struct {
	// OIDC lists the configured generic upstream OIDC providers (0, 1 or 2
	// of them), in the order they appear in the login page.
	OIDC      []oidcProviderStatus
	Google    bool
	Microsoft bool
	GitHub    bool
	Passkey   bool
}

// oidcProviderStatus describes one configured upstream OIDC provider for
// the login page.
type oidcProviderStatus struct {
	Name  string `json:"name"`
	Label string `json:"label"`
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

	var oidcProviders []oidcProviderStatus
	if cfg.Auth.UpstreamOIDC1.Enabled() {
		oidcProviders = append(oidcProviders, oidcProviderStatus{Name: auth.UpstreamProviderName1, Label: cfg.Auth.UpstreamOIDC1.Label})
	}
	if cfg.Auth.UpstreamOIDC2.Enabled() {
		oidcProviders = append(oidcProviders, oidcProviderStatus{Name: auth.UpstreamProviderName2, Label: cfg.Auth.UpstreamOIDC2.Label})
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
		passkeySessions: newOnetimeStore[passkeyCeremony](passkeyCeremonyTTL, maxPasskeyCeremonies),
		pendingSignUps:  newOnetimeStore[pendingSignUp](pendingSignUpTTL, maxPendingSignUps),
		authProviders: authProvidersStatus{
			OIDC:      oidcProviders,
			Google:    cfg.Auth.Google.Enabled(),
			Microsoft: cfg.Auth.Microsoft.Enabled(),
			GitHub:    cfg.Auth.GitHub.Enabled(),
			Passkey:   cfg.Auth.Passkey.Enabled(),
		},
	}
	if h.scimServer, err = newSCIMServer(h); err != nil {
		return nil, err
	}
	orgSvc.OnStop(h.funnel.Evict)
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

// ResolveOrg returns the ID of the organization with subdomain, for the client
// in ctx to use (see orgs.Service.Resolve).
func (h *Handlers) ResolveOrg(ctx context.Context, subdomain string) (string, error) {
	return h.orgs.Resolve(ctx, subdomain)
}

// DialOrg connects to orgID's in-process headscale instance.
func (h *Handlers) DialOrg(ctx context.Context, orgID string) (net.Conn, error) {
	return h.orgs.DialOrg(ctx, orgID)
}

// Start moves organizations' files to where they belong and backs up their
// databases, then runs
// background work, such as putting idle organizations to sleep, until ctx
// is done. It doesn't wait for the background work.
func (h *Handlers) Start(ctx context.Context) {
	if err := h.orgs.MoveDataDirs(ctx); err != nil {
		h.logger.Error("move organizations' data directories", "error", err)
	}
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

// writeError writes a JSON error body {"error": msg} with the given status code.
func (h *Handlers) writeError(w http.ResponseWriter, status int, msg string) {
	h.writeJSON(w, status, map[string]string{"error": msg})
}

func (h *Handlers) serverError(w http.ResponseWriter, r *http.Request, err error) {
	h.loggerFromContext(r.Context()).Error("request failed", "error", err)
	h.writeError(w, http.StatusInternalServerError, "internal server error")
}

type organizationResponse struct {
	Domain    string    `json:"Domain"`
	CreatedAt time.Time `json:"CreatedAt"`
	Status    string    `json:"Status"`
}

func (h *Handlers) toOrganizationResponse(org sqlcgen.Organization) organizationResponse {
	return organizationResponse{
		Domain:    org.Subdomain + "." + h.baseDomain,
		CreatedAt: org.CreatedAt,
		Status:    h.orgs.Status(org),
	}
}

// DocsContext returns the values the docs site fills in for the signed-in
// user: their organization's login server and tailnet name.
func (h *Handlers) DocsContext(w http.ResponseWriter, r *http.Request) {
	user, ok := auth.UserFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	org, err := h.queries.GetOrganization(r.Context(), user.OrganizationID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	h.writeJSON(w, http.StatusOK, map[string]string{
		"loginServer": "https://" + org.Subdomain + "." + h.baseDomain,
		"tailnetName": org.TailnetLabel + "." + h.contentDomain,
	})
}

// Session returns the currently authenticated user, plus their
// organization (including its provisioning status), as JSON. It is mounted
// behind auth.RequireAuthAPI, so reaching this handler implies a user is
// present in the request context.
func (h *Handlers) Session(w http.ResponseWriter, r *http.Request) {
	user, ok := auth.UserFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}

	org, err := h.queries.GetOrganization(r.Context(), user.OrganizationID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"user":         user,
		"organization": h.toOrganizationResponse(org),
		"version":      utils.Version,
	})
}
