package handlers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// errDirectoryInactive means the company directory says a person has left.
var errDirectoryInactive = errors.New("inactive in the company directory")

// scimTokenPrefix makes a leaked token recognizable.
const scimTokenPrefix = "ownscale-scim-"

func hashDirectoryToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// dropDirectory disconnects orgID's directory and deletes its groups, so
// callers have to sync the policy after committing. The people it suspended
// stay suspended until an admin restores them.
func dropDirectory(ctx context.Context, q *sqlcgen.Queries, orgID string) error {
	if err := q.ReleaseDirectoryUsers(ctx, orgID); err != nil {
		return err
	}
	if err := q.DeleteDirectoryGroups(ctx, orgID); err != nil {
		return err
	}
	return q.DeleteDirectoryConnection(ctx, orgID)
}

// dropUnusedDirectory disconnects orgID's directory if auto-join is no
// longer on for its login provider.
func dropUnusedDirectory(ctx context.Context, q *sqlcgen.Queries, orgID string) error {
	conn, err := q.GetDirectoryConnection(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	providers, err := directoryProviders(ctx, q, orgID)
	if err != nil || slices.Contains(providers, conn.Provider) {
		return err
	}
	return dropDirectory(ctx, q, orgID)
}

// supportsDirectory reports whether provider's logins have the same user IDs
// as a directory that speaks SCIM.
func supportsDirectory(provider string) bool {
	return auth.IsUpstreamOIDCProvider(provider) ||
		provider == auth.MicrosoftProviderName ||
		provider == auth.GoogleProviderName
}

// directoryProviders returns the login providers whose directory orgID can
// connect: those it has auto-join on for, which proves the company.
func directoryProviders(ctx context.Context, q *sqlcgen.Queries, orgID string) ([]string, error) {
	rules, err := q.ListJoinRulesByOrganization(ctx, orgID)
	if err != nil {
		return nil, err
	}
	var providers []string
	for _, r := range rules {
		if supportsDirectory(r.Provider) && !slices.Contains(providers, r.Provider) {
			providers = append(providers, r.Provider)
		}
	}
	return providers, nil
}

func (h *Handlers) scimURL() string {
	return "https://" + orgs.ConsoleDomain(h.baseDomain) + SCIMPath
}

// directoryURL returns the SCIM URL to enter in provider's directory.
func (h *Handlers) directoryURL(provider string) string {
	if provider == auth.MicrosoftProviderName {
		// Entra reads this flag and then sends PATCH requests as SCIM defines them.
		return h.scimURL() + "?aadOptscim062020"
	}
	return h.scimURL()
}

// directoryManager is callerAndOrg for endpoints only managers may use.
func (h *Handlers) directoryManager(w http.ResponseWriter, r *http.Request) (org sqlcgen.Organization, req *http.Request, ok bool) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return org, r, false
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can manage the company directory")
		return org, r, false
	}
	return org, r, true
}

// directoryResponse is the JSON shape of an organization's directory.
type directoryResponse struct {
	// Providers are the login providers whose directory can be connected.
	Providers []oidcProviderStatus `json:"providers"`
	// Connected is the provider of the connected directory, if there is one.
	Connected *oidcProviderStatus `json:"connected"`
	// URL is the connected directory's SCIM URL.
	URL string `json:"url"`
	// LastSyncAt is empty until the directory's first request.
	LastSyncAt string           `json:"lastSyncAt"`
	Users      int64            `json:"users"`
	Groups     []directoryGroup `json:"groups"`
	// Unmatched are the members the directory can't suspend.
	Unmatched []directoryMember `json:"unmatched"`
}

type directoryGroup struct {
	// Name is what the access control policy calls the group.
	Name    string `json:"name"`
	Members int64  `json:"members"`
}

type directoryMember struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// GetDirectory handles GET /api/directory. Managers only.
func (h *Handlers) GetDirectory(w http.ResponseWriter, r *http.Request) {
	org, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	res, err := h.directoryResponse(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, res)
}

// providerStatus returns the login provider name with the label its login
// button has.
func (h *Handlers) providerStatus(name string) oidcProviderStatus {
	if name == auth.MicrosoftProviderName {
		return oidcProviderStatus{Name: name, Label: "Microsoft"}
	}
	if name == auth.GoogleProviderName {
		return oidcProviderStatus{Name: name, Label: "Google"}
	}
	for _, p := range h.authProviders.OIDC {
		if p.Name == name {
			return p
		}
	}
	return oidcProviderStatus{Name: name, Label: name}
}

func (h *Handlers) directoryResponse(ctx context.Context, orgID string) (directoryResponse, error) {
	res := directoryResponse{Providers: []oidcProviderStatus{}, Groups: []directoryGroup{}, Unmatched: []directoryMember{}}
	providers, err := directoryProviders(ctx, h.queries.Queries, orgID)
	if err != nil {
		return res, err
	}
	for _, name := range providers {
		res.Providers = append(res.Providers, h.providerStatus(name))
	}
	conn, err := h.queries.GetDirectoryConnection(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return res, nil
	}
	if err != nil {
		return res, err
	}
	connected := h.providerStatus(conn.Provider)
	res.Connected = &connected
	res.URL = h.directoryURL(conn.Provider)
	if conn.LastSyncAt.Valid {
		res.LastSyncAt = conn.LastSyncAt.Time.Format(time.RFC3339)
	}
	if res.Users, err = h.queries.CountDirectoryUsers(ctx, orgID); err != nil {
		return res, err
	}
	groups, err := h.queries.ListDirectoryGroupSizes(ctx, orgID)
	if err != nil {
		return res, err
	}
	for _, g := range groups {
		res.Groups = append(res.Groups, directoryGroup{Name: orgs.DirectoryGroupName(g.Name, g.Domain), Members: g.Members})
	}
	members, err := h.queries.ListMembersOutsideDirectory(ctx, orgID)
	if err != nil {
		return res, err
	}
	for _, m := range members {
		res.Unmatched = append(res.Unmatched, directoryMember{ID: m.ID, Name: m.Name, Email: m.Email})
	}
	return res, nil
}

var (
	errNoDirectoryProvider = errors.New("auto-join is off for this provider")
	errOtherDirectory      = errors.New("another provider's directory is connected")
)

// CreateDirectoryToken handles POST /api/directory/token. Managers only. It
// connects the directory of the given provider, or replaces its token. The
// token is stored hashed, so this response is the only time it's shown.
func (h *Handlers) CreateDirectoryToken(w http.ResponseWriter, r *http.Request) {
	org, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	var req struct {
		Provider string `json:"provider"`
	}
	if !h.decodeJSONBody(w, r, &req) {
		return
	}
	token := scimTokenPrefix + rand.Text()
	err := h.setDirectoryToken(r.Context(), org.ID, req.Provider, hashDirectoryToken(token))
	switch {
	case errors.Is(err, errNoDirectoryProvider):
		h.writeError(w, http.StatusBadRequest, "turn on auto-join for this login provider first")
	case errors.Is(err, errOtherDirectory):
		h.writeError(w, http.StatusConflict, "disconnect the current directory first")
	case err != nil:
		h.serverError(w, r, err)
	default:
		h.writeJSON(w, http.StatusCreated, map[string]string{"token": token, "url": h.directoryURL(req.Provider)})
	}
}

func (h *Handlers) setDirectoryToken(ctx context.Context, orgID, provider, tokenHash string) error {
	q, commit, rollback, err := h.queries.StartTx(ctx)
	if err != nil {
		return err
	}
	defer rollback()
	rules, err := q.ListJoinRulesByOrganization(ctx, orgID)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(rules, func(r sqlcgen.OrgJoinRule) bool { return r.Provider == provider })
	if i < 0 || !supportsDirectory(provider) {
		return errNoDirectoryProvider
	}
	// The people already reported have that provider's IDs.
	conn, err := q.GetDirectoryConnection(ctx, orgID)
	if err == nil && conn.Provider != provider {
		return errOtherDirectory
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err := q.SetDirectoryToken(ctx, sqlcgen.SetDirectoryTokenParams{
		OrganizationID: orgID,
		Provider:       provider,
		TokenHash:      tokenHash,
		Domain:         strings.ToLower(rules[i].MatchValue),
	}); err != nil {
		return err
	}
	return commit()
}

// DeleteDirectory handles DELETE /api/directory. Managers only.
func (h *Handlers) DeleteDirectory(w http.ResponseWriter, r *http.Request) {
	org, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	if err := h.disconnectDirectory(r.Context(), org.ID); err != nil {
		h.serverError(w, r, err)
		return
	}
	h.orgs.SyncPolicy(r.Context(), org)
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handlers) disconnectDirectory(ctx context.Context, orgID string) error {
	q, commit, rollback, err := h.queries.StartTx(ctx)
	if err != nil {
		return err
	}
	defer rollback()
	if err := dropDirectory(ctx, q, orgID); err != nil {
		return err
	}
	return commit()
}
