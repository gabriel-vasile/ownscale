package handlers

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// errSuspendedMessage is what a suspended user is told.
const errSuspendedMessage = "your account is suspended, contact an admin of your organization"

// suspensionSyncInterval is how often devices are checked against the
// suspended members. A device can appear after a suspension, e.g. from a
// login that was already underway.
const suspensionSyncInterval = time.Minute

// suspensionSyncTimeout bounds one organization's sync.
const suspensionSyncTimeout = 10 * time.Second

// SuspendMember handles POST /api/members/{id}/suspend. The member keeps
// their account and devices, but can use neither until restored.
func (h *Handlers) SuspendMember(w http.ResponseWriter, r *http.Request) {
	h.setMemberSuspended(w, r, true)
}

// RestoreMember handles POST /api/members/{id}/restore, undoing SuspendMember.
// Their devices work again without a new login, but their revoked pre-auth
// keys don't.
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
	changed, err := h.saveSuspended(r.Context(), target, suspended)
	if errors.Is(err, errDirectoryInactive) {
		h.writeError(w, http.StatusConflict, "your company directory lists this person as inactive, reactivate them there")
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if !changed {
		h.writeError(w, http.StatusBadRequest, "transfer ownership before suspending the owner")
		return
	}
	// The suspension is saved, so runSuspensionSync retries a failure.
	err = h.syncIfAwake(r.Context(), org)
	if err != nil {
		h.loggerFromContext(r.Context()).Error("sync suspended devices", "error", err)
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true, "devicesUpdated": err == nil})
}

// saveSuspended records whether u is suspended. It returns false for an
// owner, who can't be: nobody could restore them. It returns
// errDirectoryInactive when restoring someone the directory suspends.
func (h *Handlers) saveSuspended(ctx context.Context, u sqlcgen.User, suspended bool) (bool, error) {
	q, commit, rollback, err := h.queries.StartTx(ctx)
	if err != nil {
		return false, err
	}
	defer rollback()
	n, err := q.SetUserSuspended(ctx, sqlcgen.SetUserSuspendedParams{Suspended: boolToInt64(suspended), ID: u.ID})
	if err != nil || n == 0 {
		return false, err
	}
	if _, err := applyDirectory(ctx, q, u.OrganizationID); err != nil {
		return false, err
	}
	if !suspended {
		if after, err := q.GetUserByID(ctx, u.ID); err != nil {
			return false, err
		} else if after.Suspended != 0 {
			return false, errDirectoryInactive
		}
	}
	return true, commit()
}

// runSuspensionSync keeps devices in line with the suspended members until
// ctx is done.
func (h *Handlers) runSuspensionSync(ctx context.Context) {
	t := time.NewTicker(suspensionSyncInterval)
	defer t.Stop()
	for {
		h.syncAllSuspensions(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (h *Handlers) syncAllSuspensions(ctx context.Context) {
	orgs, err := h.queries.ListOrganizations(ctx)
	if err != nil {
		h.logger.Error("list organizations", "error", err)
		return
	}
	for _, org := range orgs {
		if err := h.syncIfAwake(ctx, org); err != nil {
			h.logger.Error("sync suspended devices", "subdomain", org.Subdomain, "error", err)
		}
	}
}

// syncIfAwake runs syncSuspensions unless org sleeps: it then has no
// connected devices, and suspendOnStart catches up when one wakes it.
func (h *Handlers) syncIfAwake(ctx context.Context, org sqlcgen.Organization) error {
	client, awake := h.orgs.AwakeClient(org.Subdomain)
	if !awake {
		return nil
	}
	return h.syncSuspensions(ctx, org.ID, client)
}

// suspendOnStart applies the suspensions saved while orgID's headscale
// wasn't running. runSuspensionSync retries a failure.
func (h *Handlers) suspendOnStart(ctx context.Context, orgID string, client *hscl.Client) {
	if err := h.syncSuspensions(ctx, orgID, client); err != nil {
		h.logger.Error("sync suspended devices on start", "organization", orgID, "error", err)
	}
}

// syncSuspensions pauses the devices of orgID's suspended members, revokes
// their pre-auth keys, and resumes every other device. It must not start or
// stop headscale, as suspendOnStart runs it with the organization locked.
func (h *Handlers) syncSuspensions(ctx context.Context, orgID string, client *hscl.Client) error {
	// A slower sync could otherwise overwrite a newer one with old members.
	lock, _ := h.suspensionLocks.LoadOrStore(orgID, &sync.Mutex{})
	lock.Lock()
	defer lock.Unlock()
	// A stuck sync would keep the organization from starting.
	ctx, cancel := context.WithTimeout(ctx, suspensionSyncTimeout)
	defer cancel()

	members, err := h.queries.ListUsersByOrganization(ctx, orgID)
	if err != nil {
		return err
	}
	suspended := map[string]bool{}
	for _, m := range members {
		if m.Suspended != 0 {
			suspended[m.HeadscaleUserID] = true
		}
	}
	if len(suspended) > 0 {
		if err := revokeKeysOf(ctx, client, suspended); err != nil {
			return err
		}
	}
	return pauseDevicesOf(ctx, client, suspended)
}

// revokeKeysOf revokes the usable pre-auth keys of the headscale users in
// suspended.
func revokeKeysOf(ctx context.Context, client *hscl.Client, suspended map[string]bool) error {
	keys, err := client.ListPreAuthKeys(ctx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if k.User == nil || !suspended[k.User.ID] || k.Revoked || k.Expired {
			continue
		}
		if err := client.RevokePreAuthKey(ctx, k.ID); err != nil {
			return err
		}
	}
	return nil
}

// pauseDevicesOf pauses the devices of the headscale users in suspended and
// resumes all others. Headscale pauses a device as a whole, so on one that
// somebody else is also logged in to, only the suspended user is logged out.
func pauseDevicesOf(ctx context.Context, client *hscl.Client, suspended map[string]bool) error {
	nodes, err := client.ListNodes(ctx)
	if err != nil {
		return err
	}
	isSuspended := func(n hscl.Node) bool { return n.User != nil && suspended[n.User.ID] }
	devices := map[string][]hscl.Node{}
	for _, n := range nodes {
		devices[n.MachineKey] = append(devices[n.MachineKey], n)
	}
	for _, logins := range devices {
		hasSuspended, inUse := false, false
		for _, n := range logins {
			if isSuspended(n) {
				hasSuspended = true
			} else if !n.Expired {
				inUse = true
			}
		}
		if hasSuspended && inUse {
			for _, n := range logins {
				if isSuspended(n) && !n.Expired {
					if err := client.ExpireNode(ctx, n.ID); err != nil {
						return err
					}
				}
			}
		}
		approve := !hasSuspended || inUse
		// Every login of a device has the same approval.
		if logins[0].Approved != approve {
			if err := client.SetNodeApproval(ctx, logins[0].ID, approve); err != nil {
				return err
			}
		}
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
