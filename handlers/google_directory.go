package handlers

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/gworkspace"
)

// GoogleDirectoryCallbackPath is where Google sends admins back after they
// give access to their Workspace. It must be a redirect URI of the OAuth
// client.
const GoogleDirectoryCallbackPath = "/api/directory/google/callback"

const (
	googleStateCookie = "__Host-ownscale_google_directory"
	googleStateTTL    = 10 * time.Minute
)

// Outcomes of connecting Google, passed to the console in the URL. Must
// match GOOGLE_RESULTS in frontend/src/components/DirectoryCard.tsx.
const (
	googleConnected      = "connected"
	googleDenied         = "denied"
	googleWrongCompany   = "wrong-company"
	googleNoAccess       = "no-access"
	googleOtherDirectory = "other-directory"
	googleFailed         = "failed"
)

var (
	errNoGoogleRule     = errors.New("auto-join is off for Google")
	errUnreadableSecret = errors.New("stored credential can't be decrypted")
)

// googleDomain returns the Google Workspace orgID has auto-join for, or "".
func googleDomain(ctx context.Context, q *sqlcgen.Queries, orgID string) (string, error) {
	rules, err := q.ListJoinRulesByOrganization(ctx, orgID)
	if err != nil {
		return "", err
	}
	for _, r := range rules {
		if r.Provider == auth.GoogleProviderName {
			return r.MatchValue, nil
		}
	}
	return "", nil
}

func setGoogleStateCookie(w http.ResponseWriter, state string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     googleStateCookie,
		Value:    state,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// ConnectGoogleDirectory handles GET /api/directory/google/connect. Managers
// only. It sends the browser to Google to give access to its Workspace.
func (h *Handlers) ConnectGoogleDirectory(w http.ResponseWriter, r *http.Request) {
	org, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	if h.google == nil {
		h.writeError(w, http.StatusNotFound, "Google login isn't set up on this server")
		return
	}
	domain, err := googleDomain(r.Context(), h.queries.Queries, org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if domain == "" {
		h.writeError(w, http.StatusBadRequest, "turn on auto-join for Google accounts first")
		return
	}
	state := rand.Text()
	setGoogleStateCookie(w, state, int(googleStateTTL.Seconds()))
	http.Redirect(w, r, h.google.ConsentURL(state, domain), http.StatusSeeOther)
}

// GoogleDirectoryCallback handles GET GoogleDirectoryCallbackPath. Managers
// only. It saves the access Google gave if it can list the company's users.
func (h *Handlers) GoogleDirectoryCallback(w http.ResponseWriter, r *http.Request) {
	org, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	setGoogleStateCookie(w, "", -1)
	result := h.connectGoogle(r, org.ID)
	http.Redirect(w, r, "/invitations?"+url.Values{"directory": {result}}.Encode(), http.StatusSeeOther)
}

func (h *Handlers) connectGoogle(r *http.Request, orgID string) (result string) {
	ctx := r.Context()
	log := h.loggerFromContext(ctx)
	state, err := r.Cookie(googleStateCookie)
	if h.google == nil || err != nil || state.Value == "" ||
		subtle.ConstantTimeCompare([]byte(state.Value), []byte(r.FormValue("state"))) != 1 {
		return googleFailed
	}
	if r.FormValue("error") != "" {
		return googleDenied
	}
	grant, err := h.google.Exchange(ctx, r.FormValue("code"))
	if err != nil {
		log.Error("connect google directory", "error", err)
		return googleFailed
	}
	domain, err := googleDomain(ctx, h.queries.Queries, orgID)
	if err != nil {
		log.Error("connect google directory", "error", err)
		return googleFailed
	}
	if domain == "" || grant.Domain != domain {
		return googleWrongCompany
	}

	unlock := h.lockDirectory(orgID)
	defer unlock()
	listing, err := h.listGoogle(ctx, orgID, domain, grant.RefreshToken)
	if err == nil {
		sealed := h.secrets.seal(grant.RefreshToken, orgID)
		err = h.changeDirectory(ctx, orgID, func(q *sqlcgen.Queries) error {
			if now, err := googleDomain(ctx, q, orgID); err != nil {
				return err
			} else if now != domain {
				return errNoGoogleRule
			}
			if err := checkNoOtherDirectory(ctx, q, orgID, auth.GoogleProviderName); err != nil {
				return err
			}
			if err := q.SetGoogleDirectory(ctx, sqlcgen.SetGoogleDirectoryParams{
				OrganizationID: orgID, RefreshToken: sealed, ConnectedAs: grant.Email,
			}); err != nil {
				return err
			}
			return saveListing(ctx, q, sqlcgen.DirectoryConnection{OrganizationID: orgID, RefreshToken: sealed}, listing)
		})
	}
	switch {
	case err == nil:
		return googleConnected
	case errors.Is(err, errOtherDirectory):
		return googleOtherDirectory
	}
	log.Error("connect google directory", "error", err)
	if errors.Is(err, gworkspace.ErrForbidden) {
		return googleNoAccess
	}
	return googleFailed
}

func googlePerson(u gworkspace.User) directoryPerson {
	return directoryPerson{id: u.ID, email: u.Email, name: u.Name, active: u.Active}
}

// listGoogle reads the directory. An admin of only part of a company may get
// only those users, so members missing from the list are looked up one by
// one before they count as gone. It makes requests, so it can't run in a
// transaction.
func (h *Handlers) listGoogle(ctx context.Context, orgID, domain, refreshToken string) (directoryListing, error) {
	l := directoryListing{unknown: map[string]bool{}}
	session := h.google.Session(ctx, refreshToken)
	users, err := session.ListUsers(ctx)
	if err != nil {
		return l, err
	}
	if len(users) == 0 {
		return l, errEmptyDirectory
	}
	known := map[string]bool{}
	for _, u := range users {
		l.people = append(l.people, googlePerson(u))
		known[u.ID] = true
	}
	members, err := h.queries.ListUsersByOrganization(ctx, orgID)
	if err != nil {
		return l, err
	}
	for _, m := range members {
		if m.Provider != auth.GoogleProviderName || m.JoinKey != domain || known[m.ProviderUserID] {
			continue
		}
		u, err := session.GetUser(ctx, m.ProviderUserID)
		switch {
		case err == nil:
			l.people = append(l.people, googlePerson(u))
		case errors.Is(err, gworkspace.ErrNotFound):
			l.gone = append(l.gone, m.ProviderUserID)
		case errors.Is(err, gworkspace.ErrForbidden):
			l.unknown[m.ProviderUserID] = true
		default:
			return l, err
		}
	}
	return l, nil
}

func (h *Handlers) syncGoogleConnection(ctx context.Context, conn sqlcgen.DirectoryConnection) error {
	domain, err := googleDomain(ctx, h.queries.Queries, conn.OrganizationID)
	if err != nil {
		return err
	}
	if domain == "" {
		return errDirectoryChanged
	}
	refreshToken, err := h.secrets.open(conn.RefreshToken, conn.OrganizationID)
	if err != nil {
		return fmt.Errorf("%w: %w", errUnreadableSecret, err)
	}
	listing, err := h.listGoogle(ctx, conn.OrganizationID, domain, refreshToken)
	if err != nil {
		return err
	}
	return h.changeDirectory(ctx, conn.OrganizationID, func(q *sqlcgen.Queries) error {
		return saveListing(ctx, q, conn, listing)
	})
}

// revokingDropped runs change and, if that disconnected orgID's Google
// directory, gives the access back to Google.
func (h *Handlers) revokingDropped(ctx context.Context, orgID string, change func() error) error {
	before, err := h.queries.GetDirectoryConnection(ctx, orgID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err := change(); err != nil || before.RefreshToken == "" || h.google == nil {
		return err
	}
	if _, err := h.queries.GetDirectoryConnection(ctx, orgID); !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	refreshToken, err := h.secrets.open(before.RefreshToken, orgID)
	if err == nil {
		err = h.google.Revoke(ctx, refreshToken)
	}
	if err != nil {
		// The credential is already deleted here, so nothing can use it.
		h.loggerFromContext(ctx).Warn("revoke google access", "error", err)
	}
	return nil
}
