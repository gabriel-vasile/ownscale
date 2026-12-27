package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/ghapp"
	"github.com/gabriel-vasile/ownscale/gworkspace"
)

const (
	directorySyncInterval = time.Hour
	directorySyncTimeout  = 10 * time.Minute
)

var (
	errEmptyDirectory   = errors.New("directory listed no users")
	errDirectoryChanged = errors.New("directory was reconnected or removed meanwhile")
)

// directoryPerson is what a directory reports about one person.
type directoryPerson struct {
	id, email, name string
	active          bool
}

// directoryListing is what a directory reports about a company at one moment.
type directoryListing struct {
	people []directoryPerson
	// gone are the IDs of members the directory says it no longer has.
	gone []string
	// unknown are the IDs the directory wouldn't tell about.
	unknown map[string]bool
}

func saveDirectoryPerson(ctx context.Context, q *sqlcgen.Queries, orgID string, p directoryPerson, deleted bool) error {
	return q.SaveDirectoryUser(ctx, sqlcgen.SaveDirectoryUserParams{
		ID:             uuid.NewString(),
		OrganizationID: orgID,
		DirectoryID:    p.id,
		// Unlike addresses and names, IDs are never given to somebody else.
		UserName:    p.id,
		Email:       p.email,
		DisplayName: p.name,
		Active:      boolToInt64(p.active),
		Deleted:     boolToInt64(deleted),
	})
}

// saveListing updates the organization's directory users to l. It returns
// errDirectoryChanged unless conn is still the connection.
func saveListing(ctx context.Context, q *sqlcgen.Queries, conn sqlcgen.DirectoryConnection, l directoryListing) error {
	orgID := conn.OrganizationID
	n, err := q.SetDirectorySynced(ctx, sqlcgen.SetDirectorySyncedParams{
		OrganizationID: orgID, RefreshToken: conn.RefreshToken, InstallationID: conn.InstallationID,
	})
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
	for _, u := range l.people {
		row, ok := missing[u.id]
		delete(missing, u.id)
		if ok && row.Deleted == 0 && row.Email == u.email && row.DisplayName == u.name && row.Active == boolToInt64(u.active) {
			continue
		}
		if err := saveDirectoryPerson(ctx, q, orgID, u, false); err != nil {
			return err
		}
	}
	for _, id := range l.gone {
		if _, ok := missing[id]; ok {
			continue
		}
		if err := saveDirectoryPerson(ctx, q, orgID, directoryPerson{id: id}, true); err != nil {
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

// canList reports whether ownscale reads conn's directory itself, unlike
// SCIM ones, which send their changes.
func (h *Handlers) canList(conn sqlcgen.DirectoryConnection) bool {
	switch conn.Provider {
	case auth.GoogleProviderName:
		return h.google != nil && conn.RefreshToken != ""
	case auth.GitHubProviderName:
		return h.github != nil && conn.InstallationID != 0
	}
	return false
}

// syncDirectory reads orgID's directory and applies it to the members. If
// that fails it changes no member, and saves why for the console.
func (h *Handlers) syncDirectory(ctx context.Context, orgID string) error {
	unlock := h.lockDirectory(orgID)
	defer unlock()
	conn, err := h.queries.GetDirectoryConnection(ctx, orgID)
	if err != nil {
		return err
	}
	if !h.canList(conn) {
		return nil
	}
	if conn.Provider == auth.GitHubProviderName {
		err = h.syncGitHubConnection(ctx, conn)
	} else {
		err = h.syncGoogleConnection(ctx, conn)
	}
	if err == nil || errors.Is(err, errDirectoryChanged) {
		return nil
	}
	return errors.Join(err, h.queries.SetDirectorySyncError(context.WithoutCancel(ctx), sqlcgen.SetDirectorySyncErrorParams{
		LastError:      syncErrorMessage(err),
		OrganizationID: orgID,
		RefreshToken:   conn.RefreshToken,
		InstallationID: conn.InstallationID,
	}))
}

func syncErrorMessage(err error) string {
	switch {
	case errors.Is(err, errUnreadableSecret):
		return "This server's session secret changed. Connect Google again."
	case errors.Is(err, gworkspace.ErrRevoked):
		return "Google no longer accepts the access it gave. Connect Google again."
	case errors.Is(err, gworkspace.ErrForbidden):
		return "The connected Google account can't list your company's users. Connect with an admin's account."
	case errors.Is(err, ghapp.ErrNotFound):
		return "The app is no longer installed on your GitHub organization. Reconnect to install it again."
	case errors.Is(err, ghapp.ErrForbidden):
		return "GitHub doesn't let the app list your organization's members. Check that it isn't suspended there."
	case errors.Is(err, gworkspace.ErrTooManyUsers), errors.Is(err, ghapp.ErrTooManyMembers):
		return "Your company has more users than directory sync supports."
	case errors.Is(err, errEmptyDirectory):
		return "The directory listed no users."
	}
	return "The directory couldn't be read. Ownscale tries again every hour."
}

// SyncDirectory handles POST /api/directory/sync. Managers only. It returns
// the directory, whose lastError says whether it could be read.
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
	if !h.canList(conn) {
		h.writeError(w, http.StatusBadRequest, "no Google Workspace or GitHub organization is connected")
		return
	}
	if err := h.syncDirectory(r.Context(), org.ID); err != nil {
		h.loggerFromContext(r.Context()).Error("sync directory", "error", err)
	}
	res, err := h.directoryResponse(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, res)
}

// runDirectorySync reads every directory hourly until ctx is done.
func (h *Handlers) runDirectorySync(ctx context.Context) {
	if h.google == nil && h.github == nil {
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
		if err := h.syncDirectory(orgCtx, orgID); err != nil && ctx.Err() == nil {
			h.logger.Error("sync directory", "organization_id", orgID, "error", err)
		}
		cancel()
	}
}
