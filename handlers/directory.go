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
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// errDirectoryInactive means the company directory says a person has left.
var errDirectoryInactive = errors.New("inactive in the company directory")

// scimTokenPrefix makes a leaked token recognizable.
const scimTokenPrefix = "ownscale-scim-"

// scimProviders are the login providers whose directories can use SCIM.
var scimProviders = []string{auth.MicrosoftProviderName, auth.UpstreamProviderName}

func hashDirectoryToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// applyDirectory suspends orgID's members the directory reports as
// inactive, and restores and approves the active ones. It returns whether
// anything changed; the caller then runs syncIfAwake after committing.
func applyDirectory(ctx context.Context, q *sqlcgen.Queries, orgID string) (bool, error) {
	changes, err := q.ListDirectoryChanges(ctx, orgID)
	if err != nil || len(changes) == 0 {
		return false, err
	}
	for _, c := range changes {
		if c.Active != 0 {
			err = q.RestoreFromDirectory(ctx, c.ID)
		} else {
			err = q.SuspendFromDirectory(ctx, c.ID)
		}
		if err != nil {
			return false, err
		}
	}
	return true, nil
}

// changeDirectory runs change in a transaction, applies the directory of
// orgID to its members, and then updates their devices.
func (h *Handlers) changeDirectory(ctx context.Context, orgID string, change func(q *sqlcgen.Queries) error) error {
	changed, err := func() (bool, error) {
		q, commit, rollback, err := h.queries.StartTx(ctx)
		if err != nil {
			return false, err
		}
		defer rollback()
		if err := change(q); err != nil {
			return false, err
		}
		changed, err := applyDirectory(ctx, q, orgID)
		if err != nil {
			return false, err
		}
		return changed, commit()
	}()
	if err != nil || !changed {
		return err
	}
	// The suspensions are saved, so runSuspensionSync retries a failure.
	org, err := h.queries.GetOrganization(ctx, orgID)
	if err == nil {
		err = h.syncIfAwake(ctx, org)
	}
	if err != nil {
		h.loggerFromContext(ctx).Error("sync suspended devices", "error", err)
	}
	return nil
}

// followDirectory applies what the directory last reported to orgID's members.
func (h *Handlers) followDirectory(ctx context.Context, orgID string) error {
	return h.changeDirectory(ctx, orgID, func(*sqlcgen.Queries) error { return nil })
}

// directoryUserOf returns what orgID's directory reports about the person
// provider knows as userID. ok is false if it doesn't know them.
func directoryUserOf(ctx context.Context, q *sqlcgen.Queries, orgID, provider, userID string) (u sqlcgen.DirectoryUser, ok bool, err error) {
	conn, err := q.GetDirectoryConnection(ctx, orgID)
	if err == nil && conn.Provider != provider {
		return sqlcgen.DirectoryUser{}, false, nil
	}
	if err == nil {
		u, err = q.GetDirectoryUserByDirectoryID(ctx, sqlcgen.GetDirectoryUserByDirectoryIDParams{
			OrganizationID: orgID,
			DirectoryID:    userID,
		})
	}
	if errors.Is(err, sql.ErrNoRows) {
		return sqlcgen.DirectoryUser{}, false, nil
	}
	return u, err == nil, err
}

// dropDirectory disconnects orgID's directory. The people it suspended stay
// suspended until an admin restores them.
func dropDirectory(ctx context.Context, q *sqlcgen.Queries, orgID string) error {
	if err := q.KeepDirectorySuspensions(ctx, orgID); err != nil {
		return err
	}
	return q.DeleteDirectoryConnection(ctx, orgID)
}

// dropUnusedDirectory disconnects orgID's directory if auto-join is no
// longer on for its company.
func dropUnusedDirectory(ctx context.Context, q *sqlcgen.Queries, orgID string) error {
	conn, err := q.GetDirectoryConnection(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	rules, err := q.ListJoinRulesByOrganization(ctx, orgID)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(rules, func(r sqlcgen.OrgJoinRule) bool { return r.Provider == conn.Provider }) {
		return nil
	}
	return dropDirectory(ctx, q, orgID)
}

// scimProvider returns the login provider orgID's directory would list the
// users of, or "" if the organization can't use SCIM.
func scimProvider(ctx context.Context, q *sqlcgen.Queries, orgID string) (string, error) {
	rules, err := q.ListJoinRulesByOrganization(ctx, orgID)
	if err != nil {
		return "", err
	}
	for _, r := range rules {
		if slices.Contains(scimProviders, r.Provider) {
			return r.Provider, nil
		}
	}
	return "", nil
}

func (h *Handlers) scimURL() string {
	return "https://" + orgs.ConsoleDomain(h.baseDomain) + SCIMPath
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
	// SCIM is whether the organization can connect a SCIM directory, and
	// GoogleDomain the Google Workspace it can connect, if any.
	SCIM         bool   `json:"scim"`
	GoogleDomain string `json:"googleDomain"`
	Connected    bool   `json:"connected"`
	// Provider is the login provider the connected directory belongs to.
	Provider string `json:"provider"`
	URL      string `json:"url"`
	// ConnectedAs is the address of the Google admin who gave access, or the
	// GitHub organization's name.
	ConnectedAs string `json:"connectedAs"`
	// LastSyncAt is empty until the directory's first request or listing.
	LastSyncAt string `json:"lastSyncAt"`
	// LastError is why the last sync failed, if it did.
	LastError string `json:"lastError"`
	Users     int64  `json:"users"`
	// OwnerLeft is whether the directory reports the owner as inactive.
	// Owners are never suspended, so somebody has to act on it.
	OwnerLeft bool `json:"ownerLeft"`
	// Unmatched are the members the directory can't suspend.
	Unmatched []directoryMember `json:"unmatched"`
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

func (h *Handlers) directoryResponse(ctx context.Context, orgID string) (directoryResponse, error) {
	res := directoryResponse{URL: h.scimURL(), Unmatched: []directoryMember{}}
	provider, err := scimProvider(ctx, h.queries.Queries, orgID)
	if err != nil {
		return res, err
	}
	res.SCIM = provider != ""
	if h.google != nil {
		if res.GoogleDomain, err = googleDomain(ctx, h.queries.Queries, orgID); err != nil {
			return res, err
		}
	}
	conn, err := h.queries.GetDirectoryConnection(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return res, nil
	}
	if err != nil {
		return res, err
	}
	res.Connected = true
	res.Provider = conn.Provider
	res.ConnectedAs = conn.ConnectedAs
	res.LastError = conn.LastError
	if conn.LastSyncAt.Valid {
		res.LastSyncAt = conn.LastSyncAt.Time.Format(time.RFC3339)
	}
	if res.Users, err = h.queries.CountDirectoryUsers(ctx, orgID); err != nil {
		return res, err
	}
	members, err := h.queries.ListMembersOutsideDirectory(ctx, orgID)
	if err != nil {
		return res, err
	}
	for _, m := range members {
		res.Unmatched = append(res.Unmatched, directoryMember{ID: m.ID, Name: m.Name, Email: m.Email})
	}
	owner, err := h.queries.GetOrganizationOwner(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return res, nil
	}
	if err != nil {
		return res, err
	}
	d, ok, err := directoryUserOf(ctx, h.queries.Queries, orgID, owner.Provider, owner.ProviderUserID)
	res.OwnerLeft = ok && d.Active == 0
	return res, err
}

// errOtherDirectory means the organization already has another kind of
// directory. Their users would mix.
var errOtherDirectory = errors.New("another directory is connected")

func checkNoOtherDirectory(ctx context.Context, q *sqlcgen.Queries, orgID string, providers ...string) error {
	conn, err := q.GetDirectoryConnection(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err == nil && !slices.Contains(providers, conn.Provider) {
		return errOtherDirectory
	}
	return err
}

var errNoSCIM = errors.New("organization can't use SCIM")

// CreateDirectoryToken handles POST /api/directory/token. Managers only. It
// connects the directory, or replaces its token. The token is stored
// hashed, so this response is the only time it's shown.
func (h *Handlers) CreateDirectoryToken(w http.ResponseWriter, r *http.Request) {
	org, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	token := scimTokenPrefix + rand.Text()
	err := h.changeDirectory(r.Context(), org.ID, func(q *sqlcgen.Queries) error {
		provider, err := scimProvider(r.Context(), q, org.ID)
		if err != nil {
			return err
		}
		if provider == "" {
			return errNoSCIM
		}
		if err := checkNoOtherDirectory(r.Context(), q, org.ID, scimProviders...); err != nil {
			return err
		}
		return q.SetDirectoryToken(r.Context(), sqlcgen.SetDirectoryTokenParams{
			OrganizationID: org.ID,
			Provider:       provider,
			TokenHash:      hashDirectoryToken(token),
		})
	})
	if errors.Is(err, errNoSCIM) {
		h.writeError(w, http.StatusBadRequest, "turn on auto-join for Microsoft or SSO accounts first")
		return
	}
	if errors.Is(err, errOtherDirectory) {
		h.writeError(w, http.StatusConflict, "disconnect the other directory first")
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusCreated, map[string]string{"token": token, "url": h.scimURL()})
}

// DeleteDirectory handles DELETE /api/directory. Managers only.
func (h *Handlers) DeleteDirectory(w http.ResponseWriter, r *http.Request) {
	org, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	conn, err := h.queries.GetDirectoryConnection(r.Context(), org.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		h.serverError(w, r, err)
		return
	}
	// GitHub's rule relies on the directory to notice who left.
	if conn.Provider == auth.GitHubProviderName {
		h.writeError(w, http.StatusBadRequest, "turn off auto-join for GitHub instead")
		return
	}
	err = h.revokingDropped(r.Context(), org.ID, func() error {
		return h.changeDirectory(r.Context(), org.ID, func(q *sqlcgen.Queries) error {
			return dropDirectory(r.Context(), q, org.ID)
		})
	})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
