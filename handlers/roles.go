package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// Roles a user can hold within their organization. Owners and admins
// (managers) can change everything; every other role acts like
// RoleMember, which can only manage its own machines and pre-auth keys.
const (
	RoleOwner        = "owner"
	RoleAdmin        = "admin"
	RoleNetworkAdmin = "network_admin"
	RoleITAdmin      = "it_admin"
	RoleAuditor      = "auditor"
	RoleMember       = "member"
)

// isManager reports whether role can manage members and invites
// (everything except transferring ownership, which is owner-only).
func isManager(role string) bool {
	return role == RoleOwner || role == RoleAdmin
}

// ownsHeadscaleUser reports whether caller is linked to the headscale user
// hsUserID.
func ownsHeadscaleUser(caller *sqlcgen.User, hsUserID string) bool {
	return caller.HeadscaleUserID == hsUserID
}

// assignableUser is a member of the caller's organization that the caller
// may register machines and create pre-auth keys for. ID is the member's
// ownscale user ID.
type assignableUser struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
}

// assignableUsers returns the members of caller's organization that caller
// may register machines and create pre-auth keys for: all of them for
// managers, otherwise only caller. They come from ownscale, so they're
// known before the organization's headscale first starts.
func (h *Handlers) assignableUsers(ctx context.Context, caller *sqlcgen.User) ([]assignableUser, error) {
	if caller == nil {
		return []assignableUser{}, nil
	}
	members, err := h.queries.ListUsersByOrganization(ctx, caller.OrganizationID)
	if err != nil {
		return nil, err
	}
	out := make([]assignableUser, 0, len(members))
	for _, m := range members {
		if canAssignTo(caller, m.ID) {
			out = append(out, assignableUser{ID: m.ID, Name: m.Name, Email: m.Email})
		}
	}
	return out, nil
}

// canAssignTo reports whether caller may register machines and create
// pre-auth keys for the member memberID.
func canAssignTo(caller *sqlcgen.User, memberID string) bool {
	return caller != nil && (isManager(caller.Role) || caller.ID == memberID)
}

// requireManager answers 403 with msg unless the caller is an owner or
// admin.
func requireManager(ctx context.Context, msg string) error {
	caller, ok := auth.UserFromContext(ctx)
	if !ok {
		return errorf(http.StatusUnauthorized, "unauthenticated")
	}
	if !isManager(caller.Role) {
		return errorf(http.StatusForbidden, "%s", msg)
	}
	return nil
}

// nodeAccess answers 403 unless the caller is a manager or owns node
// nodeID. Members may only act on their own machines.
func (h *Handlers) nodeAccess(ctx context.Context, client *hscl.Client, nodeID string) error {
	caller, ok := auth.UserFromContext(ctx)
	if !ok {
		return errorf(http.StatusUnauthorized, "unauthenticated")
	}
	if isManager(caller.Role) {
		return nil
	}
	node, err := client.GetNode(ctx, nodeID)
	if err != nil && !errors.Is(err, hscl.ErrNotFound) {
		return h.internalError(ctx, err)
	}
	if err == nil && node.User != nil && ownsHeadscaleUser(caller, node.User.ID) {
		return nil
	}
	return errorf(http.StatusForbidden, "you can only manage your own devices")
}
