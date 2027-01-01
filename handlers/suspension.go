package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// errSuspendedMessage is what a suspended user is told.
const errSuspendedMessage = "your account is suspended, contact an admin of your organization"

// logOutTimeout bounds restarting headscale and logging a member out.
const logOutTimeout = time.Minute

// SuspendMember handles POST /api/members/{id}/suspend. The member keeps
// their account, but can't use it until restored, and their devices are
// logged out. If that fails they stay suspended, and suspending them again retries.
func (h *Handlers) SuspendMember(w http.ResponseWriter, r *http.Request) {
	h.setMemberSuspended(w, r, true)
}

// RestoreMember handles POST /api/members/{id}/restore. The member can sign
// in again, on each device too; revoked pre-auth keys stay revoked.
func (h *Handlers) RestoreMember(w http.ResponseWriter, r *http.Request) {
	h.setMemberSuspended(w, r, false)
}

func (h *Handlers) setMemberSuspended(w http.ResponseWriter, r *http.Request, suspended bool) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can suspend and restore members")
		return
	}
	target, ok := h.targetMember(w, r, org.ID)
	if !ok {
		return
	}
	if target.ID == caller.ID {
		h.writeError(w, http.StatusBadRequest, "you can't suspend yourself")
		return
	}
	err := h.saveSuspended(r.Context(), target, suspended)
	if errors.Is(err, errOwnerSuspension) {
		h.writeError(w, http.StatusBadRequest, "transfer ownership before suspending the owner")
		return
	}
	if errors.Is(err, errDirectoryInactive) {
		h.writeError(w, http.StatusConflict, "your company's directory says this person left, reactivate them there")
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.orgs.SyncPolicy(r.Context(), org)
	if suspended {
		// The suspension is saved first, so no new login can start meanwhile.
		if err := h.logOut(r.Context(), org, target.HeadscaleUserID); err != nil {
			h.loggerFromContext(r.Context()).Error("log out suspended member", "error", err)
			h.writeError(w, http.StatusServiceUnavailable, "the member is suspended, but their devices couldn't be logged out, restore and suspend them again to retry")
			return
		}
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// errOwnerSuspension means the organization's owner was to be suspended.
var errOwnerSuspension = errors.New("the owner can't be suspended")

// saveSuspended suspends or restores u. Suspending also deletes their
// unused invites, which they could otherwise accept with another account.
// Restoring someone the company directory lists as inactive fails with
// errDirectoryInactive.
func (h *Handlers) saveSuspended(ctx context.Context, u sqlcgen.User, suspended bool) error {
	q, commit, rollback, err := h.queries.StartTx(ctx)
	if err != nil {
		return err
	}
	defer rollback()
	n, err := q.SetUserSuspended(ctx, sqlcgen.SetUserSuspendedParams{Suspended: boolToInt64(suspended), ID: u.ID})
	if err != nil {
		return err
	}
	// Nobody could restore a suspended owner, so the query skips them.
	if n == 0 {
		return errOwnerSuspension
	}
	if suspended {
		if err := q.DeletePendingInvitesByCreator(ctx, u.ID); err != nil {
			return err
		}
	} else if u, err := q.GetUserByID(ctx, u.ID); err != nil {
		return err
	} else if u.DirectoryInactive != 0 {
		return errDirectoryInactive
	}
	return commit()
}

// lockLogOuts waits until no other member of orgID is being logged out, as
// that restarts headscale. It returns the function to unlock with.
func (h *Handlers) lockLogOuts(orgID string) (unlock func()) {
	mu, _ := h.logOutLocks.LoadOrStore(orgID, new(sync.Mutex))
	mu.Lock()
	return mu.Unlock
}

// logOut revokes the pre-auth keys of the headscale user hsUserID and logs
// out their devices. It restarts headscale first: a login waiting on its
// confirmation page would otherwise still add a device later, as confirming
// it doesn't ask ownscale again.
func (h *Handlers) logOut(ctx context.Context, org sqlcgen.Organization, hsUserID string) error {
	defer h.lockLogOuts(org.ID)()

	// An admin closing the page mustn't leave the job half done.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), logOutTimeout)
	defer cancel()

	if err := h.orgs.ForOrg(org).Restart(ctx); err != nil {
		return err
	}
	return h.orgs.WithClient(ctx, org.ID, func(client *hscl.Client) error {
		return endLogins(ctx, client, hsUserID)
	})
}

// endLogins revokes the pre-auth keys of the headscale user hsUserID and logs
// out their devices.
func endLogins(ctx context.Context, client *hscl.Client, hsUserID string) error {
	keys, err := client.ListPreAuthKeys(ctx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if !usableKeyOf(k, hsUserID) {
			continue
		}
		if err := client.RevokePreAuthKey(ctx, k.ID); err != nil {
			return err
		}
	}
	nodes, err := client.ListNodes(ctx)
	if err != nil {
		return err
	}
	// On a device others are logged in to as well, their logins are kept.
	for _, n := range nodes {
		if !loggedInNodeOf(n, hsUserID) {
			continue
		}
		if err := client.ExpireNode(ctx, n.ID); err != nil {
			return err
		}
	}
	return nil
}

func usableKeyOf(k hscl.PreAuthKey, hsUserID string) bool {
	return k.User != nil && k.User.ID == hsUserID && !k.Revoked && !k.Expired
}

func loggedInNodeOf(n hscl.Node, hsUserID string) bool {
	return n.User != nil && n.User.ID == hsUserID && !n.Expired
}

// hasLogins reports whether the headscale user hsUserID has devices logged
// in or keys to log in more.
func (h *Handlers) hasLogins(ctx context.Context, org sqlcgen.Organization, hsUserID string) (found bool, err error) {
	defer h.lockLogOuts(org.ID)()

	err = h.orgs.WithClient(ctx, org.ID, func(client *hscl.Client) error {
		keys, err := client.ListPreAuthKeys(ctx)
		if err != nil {
			return err
		}
		nodes, err := client.ListNodes(ctx)
		if err != nil {
			return err
		}
		found = slices.ContainsFunc(keys, func(k hscl.PreAuthKey) bool { return usableKeyOf(k, hsUserID) }) ||
			slices.ContainsFunc(nodes, func(n hscl.Node) bool { return loggedInNodeOf(n, hsUserID) })
		return nil
	})
	return found, err
}

// errNotLoggedOut means a member was suspended but may still have devices
// logged in.
var errNotLoggedOut = errors.New("suspended member couldn't be logged out")

// logOutSuspended logs out the member the directory changed from before to
// after, if they are suspended. As that restarts headscale, it's skipped for
// people who can't have a login to end.
func (h *Handlers) logOutSuspended(ctx context.Context, org sqlcgen.Organization, before, after sqlcgen.User) error {
	if after.Suspended == 0 {
		return nil
	}
	if before.Suspended != 0 || !after.LastLoginAt.Valid {
		left, err := h.hasLogins(ctx, org, after.HeadscaleUserID)
		if err != nil {
			return fmt.Errorf("%w: %w", errNotLoggedOut, err)
		}
		if !left {
			return nil
		}
	}
	if err := h.logOut(ctx, org, after.HeadscaleUserID); err != nil {
		return fmt.Errorf("%w: %w", errNotLoggedOut, err)
	}
	return nil
}

// ownedBySuspended reports whether a suspended member of the caller's
// organization owns node nodeID.
func (h *Handlers) ownedBySuspended(r *http.Request, client *hscl.Client, nodeID string) (bool, error) {
	caller, ok := auth.UserFromContext(r.Context())
	if !ok {
		return false, nil
	}
	node, err := client.GetNode(r.Context(), nodeID)
	if err != nil {
		return false, err
	}
	members, err := h.queries.ListUsersByOrganization(r.Context(), caller.OrganizationID)
	if err != nil {
		return false, err
	}
	for i := range members {
		if members[i].Suspended != 0 && node.User != nil && ownsHeadscaleUser(&members[i], node.User.ID) {
			return true, nil
		}
	}
	return false, nil
}
