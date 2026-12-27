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
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/gworkspace"
)

// GoogleDirectoryCallbackPath is where Google sends admins back after they
// give access to their Workspace. It must be a redirect URI of the OAuth
// client.
const GoogleDirectoryCallbackPath = "/api/directory/google/callback"

const (
	googleStateCookie     = "__Host-ownscale_google_directory"
	googleStateTTL        = 10 * time.Minute
	directorySyncInterval = time.Hour
	directorySyncTimeout  = 10 * time.Minute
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
	errEmptyDirectory   = errors.New("google listed no users")
	errDirectoryChanged = errors.New("directory was reconnected or removed meanwhile")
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
			return saveListing(ctx, q, orgID, sealed, listing)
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

// googleListing is what Google reports about a company at one moment.
type googleListing struct {
	users []gworkspace.User
	// gone are the IDs of members Google says it no longer has.
	gone []string
	// unknown are the IDs Google wouldn't tell about.
	unknown map[string]bool
}

// listGoogle reads the directory. An admin of only part of a company may get
// only those users, so members missing from the list are looked up one by
// one before they count as gone. It makes requests, so it can't run in a
// transaction.
func (h *Handlers) listGoogle(ctx context.Context, orgID, domain, refreshToken string) (googleListing, error) {
	l := googleListing{unknown: map[string]bool{}}
	session := h.google.Session(ctx, refreshToken)
	var err error
	if l.users, err = session.ListUsers(ctx); err != nil {
		return l, err
	}
	if len(l.users) == 0 {
		return l, errEmptyDirectory
	}
	known := map[string]bool{}
	for _, u := range l.users {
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
			l.users = append(l.users, u)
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

// saveListing updates orgID's directory users to l. It returns
// errDirectoryChanged unless the connection still has sealedToken.
func saveListing(ctx context.Context, q *sqlcgen.Queries, orgID, sealedToken string, l googleListing) error {
	n, err := q.SetDirectorySynced(ctx, sqlcgen.SetDirectorySyncedParams{OrganizationID: orgID, RefreshToken: sealedToken})
	if err != nil {
		return err
	}
	if n == 0 {
		return errDirectoryChanged
	}
	rows, err := q.ListEveryDirectoryUser(ctx, orgID)
	if err != nil {
		return err
	}
	missing := make(map[string]sqlcgen.DirectoryUser, len(rows))
	for _, row := range rows {
		missing[row.DirectoryID] = row
	}
	save := func(u gworkspace.User, deleted bool) error {
		return q.SaveDirectoryUser(ctx, sqlcgen.SaveDirectoryUserParams{
			ID:             uuid.NewString(),
			OrganizationID: orgID,
			DirectoryID:    u.ID,
			// Unlike addresses, IDs are never given to somebody else.
			UserName:    u.ID,
			Email:       u.Email,
			DisplayName: u.Name,
			Active:      boolToInt64(u.Active),
			Deleted:     boolToInt64(deleted),
		})
	}
	for _, u := range l.users {
		row, ok := missing[u.ID]
		delete(missing, u.ID)
		if ok && row.Deleted == 0 && row.Email == u.Email && row.DisplayName == u.Name && row.Active == boolToInt64(u.Active) {
			continue
		}
		if err := save(u, false); err != nil {
			return err
		}
	}
	for _, id := range l.gone {
		if _, ok := missing[id]; ok {
			continue
		}
		if err := save(gworkspace.User{ID: id}, true); err != nil {
			return err
		}
	}
	for id, row := range missing {
		if row.Deleted != 0 || l.unknown[id] {
			continue
		}
		if err := q.MarkDirectoryUserDeleted(ctx, sqlcgen.MarkDirectoryUserDeletedParams{OrganizationID: orgID, ID: row.ID}); err != nil {
			return err
		}
	}
	return nil
}

// lockDirectory keeps an older listing from being saved over a newer one.
func (h *Handlers) lockDirectory(orgID string) (unlock func()) {
	mu, _ := h.directoryLocks.LoadOrStore(orgID, &sync.Mutex{})
	mu.Lock()
	return mu.Unlock
}

// syncGoogle reads orgID's Google directory and applies it to the members.
// If that fails it changes no member, and saves why for the console.
func (h *Handlers) syncGoogle(ctx context.Context, orgID string) error {
	unlock := h.lockDirectory(orgID)
	defer unlock()
	conn, err := h.queries.GetDirectoryConnection(ctx, orgID)
	if err != nil {
		return err
	}
	err = h.syncGoogleConnection(ctx, conn)
	if err == nil || errors.Is(err, errDirectoryChanged) {
		return nil
	}
	return errors.Join(err, h.queries.SetDirectorySyncError(context.WithoutCancel(ctx), sqlcgen.SetDirectorySyncErrorParams{
		LastError: syncErrorMessage(err), OrganizationID: orgID, RefreshToken: conn.RefreshToken,
	}))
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
		return saveListing(ctx, q, conn.OrganizationID, conn.RefreshToken, listing)
	})
}

func syncErrorMessage(err error) string {
	switch {
	case errors.Is(err, errUnreadableSecret):
		return "This server's session secret changed. Connect Google again."
	case errors.Is(err, gworkspace.ErrRevoked):
		return "Google no longer accepts the access it gave. Connect Google again."
	case errors.Is(err, gworkspace.ErrForbidden):
		return "The connected Google account can't list your company's users. Connect with an admin's account."
	case errors.Is(err, gworkspace.ErrTooManyUsers):
		return "Your company has more users than directory sync supports."
	case errors.Is(err, errEmptyDirectory):
		return "Google listed no users."
	}
	return "Google's directory couldn't be read. Ownscale tries again every hour."
}

// SyncDirectory handles POST /api/directory/sync. Managers only. It returns
// the directory, whose lastError says whether Google could be read.
func (h *Handlers) SyncDirectory(w http.ResponseWriter, r *http.Request) {
	org, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	conn, err := h.queries.GetDirectoryConnection(r.Context(), org.ID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		h.serverError(w, r, err)
		return
	}
	if conn.RefreshToken == "" || h.google == nil {
		h.writeError(w, http.StatusBadRequest, "Google Workspace isn't connected")
		return
	}
	if err := h.syncGoogle(r.Context(), org.ID); err != nil {
		h.loggerFromContext(r.Context()).Error("sync google directory", "error", err)
	}
	res, err := h.directoryResponse(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, res)
}

// runDirectorySync reads every Google directory hourly until ctx is done.
func (h *Handlers) runDirectorySync(ctx context.Context) {
	if h.google == nil {
		return
	}
	t := time.NewTicker(directorySyncInterval)
	defer t.Stop()
	for {
		h.syncAllDirectories(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (h *Handlers) syncAllDirectories(ctx context.Context) {
	orgIDs, err := h.queries.ListPolledDirectories(ctx)
	if err != nil {
		h.logger.Error("list directories to sync", "error", err)
		return
	}
	for _, orgID := range orgIDs {
		orgCtx, cancel := context.WithTimeout(ctx, directorySyncTimeout)
		if err := h.syncGoogle(orgCtx, orgID); err != nil && ctx.Err() == nil {
			h.logger.Error("sync google directory", "organization_id", orgID, "error", err)
		}
		cancel()
	}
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
