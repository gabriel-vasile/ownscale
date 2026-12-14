package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// member is the JSON shape of an org member returned by ListMembers. The
// member's headscale user is an internal implementation detail and
// deliberately not exposed here --
// headscale users aren't a concept end-users should need to know about.
type member struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Email string `json:"email"`
	Role  string `json:"role" enum:"owner,admin,network_admin,it_admin,auditor,member"`
}

// toMember converts u into its JSON representation.
func toMember(u sqlcgen.User) member {
	return member{ID: u.ID, Name: u.Name, Email: u.Email, Role: u.Role}
}

// members is the caller's organization's members.
type members struct {
	Members []member `json:"members" nullable:"false"`
	// CanManage reports whether the caller is an owner or admin.
	CanManage  bool   `json:"canManage"`
	CallerID   string `json:"callerId"`
	CallerRole string `json:"callerRole" enum:"owner,admin,network_admin,it_admin,auditor,member"`
}

type membersOutput struct{ Body members }

func (h *Handlers) listMembers(ctx context.Context, _ *struct{}) (*membersOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	users, err := h.queries.ListUsersByOrganization(ctx, org.ID)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	out := make([]member, 0, len(users))
	for _, u := range users {
		out = append(out, toMember(u))
	}
	return &membersOutput{Body: members{
		Members:    out,
		CanManage:  isManager(caller.Role),
		CallerID:   caller.ID,
		CallerRole: caller.Role,
	}}, nil
}

// targetMember loads member id, answering 404 unless it belongs to
// organization orgID.
func (h *Handlers) targetMember(ctx context.Context, id, orgID string) (sqlcgen.User, error) {
	target, err := h.queries.GetUserByID(ctx, id)
	if errors.Is(err, sql.ErrNoRows) || err == nil && target.OrganizationID != orgID {
		return sqlcgen.User{}, errorf(http.StatusNotFound, "member not found")
	}
	if err != nil {
		return sqlcgen.User{}, h.internalError(ctx, err)
	}
	return target, nil
}

type updateMemberRoleInput struct {
	ID   string `path:"id"`
	Body struct {
		Role string `json:"role" enum:"owner,admin,network_admin,it_admin,auditor,member"`
	}
}

// updateMemberRole changes another member's role, which only a manager
// may do. The owner role only changes through transferOwnership, so it is
// refused both as the target's role and as the new one.
func (h *Handlers) updateMemberRole(ctx context.Context, in *updateMemberRoleInput) (*okOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can change member roles")
	}
	target, err := h.targetMember(ctx, in.ID, org.ID)
	if err != nil {
		return nil, err
	}
	role := in.Body.Role
	if target.Role == RoleOwner || role == RoleOwner {
		return nil, errorf(http.StatusBadRequest, "use transfer-ownership to change the owner")
	}
	if err := h.queries.UpdateUserRole(ctx, sqlcgen.UpdateUserRoleParams{Role: role, ID: target.ID}); err != nil {
		return nil, h.internalError(ctx, err)
	}
	return okResult, nil
}

// removeMember deletes a member's account, headscale user and machines, so
// they drop off the tailnet; logging in again makes a fresh account. Only
// a manager may, and never for the owner: ownership must be transferred
// first, so an organization always has an owner.
func (h *Handlers) removeMember(ctx context.Context, in *idInput) (*okOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can remove members")
	}
	target, err := h.targetMember(ctx, in.ID, org.ID)
	if err != nil {
		return nil, err
	}
	if target.Role == RoleOwner {
		return nil, errorf(http.StatusBadRequest, "transfer ownership before removing the owner")
	}
	client, _ := headscaleFromContext(ctx)
	if err := h.deleteAccount(ctx, client, target); err != nil {
		return nil, h.internalError(ctx, err)
	}
	return okResult, nil
}

// deleteOwnAccount deletes the caller's own account and logs them out. An
// owner may only once they're the organization's last member, and the
// organization is deleted with them.
func (h *Handlers) deleteOwnAccount(ctx context.Context, _ *struct{}) (*struct{}, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if caller.Role == RoleOwner {
		members, err := h.queries.ListUsersByOrganization(ctx, org.ID)
		if err != nil {
			return nil, h.internalError(ctx, err)
		}
		if len(members) > 1 {
			return nil, errorf(http.StatusConflict, "transfer ownership or remove all other members before deleting your account")
		}
		err = h.orgs.ForOrg(org).Delete(ctx)
	} else {
		client, _ := headscaleFromContext(ctx)
		err = h.deleteAccount(ctx, client, *caller)
	}
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	w, r := rawHTTPFromContext(ctx)
	if err := auth.ClearUserSession(w, r); err != nil {
		return nil, h.internalError(ctx, err)
	}
	return nil, nil
}

// deleteAccount removes u's headscale user and machines, then the account.
// Headscale goes first: if the account were deleted first, a failure there
// would leave the machines on the tailnet with nothing in the console to
// retry from.
func (h *Handlers) deleteAccount(ctx context.Context, client *hscl.Client, u sqlcgen.User) error {
	if err := client.DeleteUserAndNodes(ctx, u.HeadscaleUserID); err != nil {
		return err
	}
	return h.queries.DeleteUser(ctx, u.ID)
}

type transferOwnershipInput struct {
	Body struct {
		MemberID string `json:"memberId"`
	}
}

// transferOwnership makes another member the owner and the caller, who
// must be the owner, an admin, so there's always exactly one owner.
func (h *Handlers) transferOwnership(ctx context.Context, in *transferOwnershipInput) (*okOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if caller.Role != RoleOwner {
		return nil, errorf(http.StatusForbidden, "only the owner can transfer ownership")
	}
	target, err := h.targetMember(ctx, in.Body.MemberID, org.ID)
	if err != nil {
		return nil, err
	}
	if target.ID == caller.ID {
		return nil, errorf(http.StatusBadRequest, "you already own this organization")
	}
	if err := h.swapOwner(ctx, caller.ID, target.ID); err != nil {
		return nil, h.internalError(ctx, err)
	}
	return okResult, nil
}

// swapOwner makes newOwnerID the owner and ownerID an admin, both or
// neither.
func (h *Handlers) swapOwner(ctx context.Context, ownerID, newOwnerID string) error {
	q, commit, rollback, err := h.queries.StartTx(ctx)
	if err != nil {
		return err
	}
	defer rollback()
	if err := q.UpdateUserRole(ctx, sqlcgen.UpdateUserRoleParams{Role: RoleOwner, ID: newOwnerID}); err != nil {
		return err
	}
	if err := q.UpdateUserRole(ctx, sqlcgen.UpdateUserRoleParams{Role: RoleAdmin, ID: ownerID}); err != nil {
		return err
	}
	return commit()
}
