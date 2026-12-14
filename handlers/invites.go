package handlers

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/rs/xid"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
)

// inviteTokenTTL is how long a created invite remains acceptable.
const inviteTokenTTL = 7 * 24 * time.Hour

// invite is the JSON shape returned for a pending invite.
type invite struct {
	ID        string  `json:"id"`
	Name      *string `json:"name"`
	Role      string  `json:"role" enum:"owner,admin,network_admin,it_admin,auditor,member"`
	Token     string  `json:"token"`
	CreatedAt string  `json:"createdAt"`
	ExpiresAt string  `json:"expiresAt"`
}

func toInvite(i sqlcgen.Invite) invite {
	v := invite{
		ID:        i.ID,
		Role:      i.Role,
		Token:     i.Token,
		CreatedAt: i.CreatedAt.Format(time.RFC3339),
		ExpiresAt: i.ExpiresAt.Format(time.RFC3339),
	}
	if i.Name.Valid {
		v.Name = &i.Name.String
	}
	return v
}

// randomToken returns a random URL-safe hex token, suitable for an invite
// link (/invite/{token}).
func randomToken() (_ string, err error) {
	defer derrors.Wrap(&err, "handlers.randomToken()")

	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

type createInviteInput struct {
	Body struct {
		Name string `json:"name,omitempty"`
		// Role defaults to member.
		Role string `json:"role,omitempty" enum:"owner,admin,network_admin,it_admin,auditor,member"`
	}
}

// createdInvite is a new invite, whose /invite/{token} link the caller
// shares.
type createdInvite struct {
	Invite invite `json:"invite"`
}

type createdInviteOutput struct{ Body createdInvite }

// createInvite creates an invite to the caller's organization, which only
// a manager may. It doesn't send anything: the caller shares the link.
func (h *Handlers) createInvite(ctx context.Context, in *createInviteInput) (*createdInviteOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can invite members")
	}
	role := in.Body.Role
	if role == "" {
		role = RoleMember
	}
	if role == RoleOwner {
		return nil, errorf(http.StatusBadRequest, "invalid role")
	}
	token, err := randomToken()
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	name := sql.NullString{}
	if in.Body.Name != "" {
		name = sql.NullString{String: in.Body.Name, Valid: true}
	}
	inv, err := h.queries.CreateInvite(ctx, sqlcgen.CreateInviteParams{
		ID:             xid.New().String(),
		OrganizationID: org.ID,
		Name:           name,
		Role:           role,
		Token:          token,
		CreatedBy:      caller.ID,
		ExpiresAt:      time.Now().Add(inviteTokenTTL),
	})
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	return &createdInviteOutput{Body: createdInvite{Invite: toInvite(inv)}}, nil
}

// invites are an organization's pending invites.
type invites struct {
	Invites []invite `json:"invites" nullable:"false"`
}

type invitesOutput struct{ Body invites }

// listInvites returns the organization's pending invites, which only a
// manager may see.
func (h *Handlers) listInvites(ctx context.Context, _ *struct{}) (*invitesOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can view invites")
	}
	rows, err := h.queries.ListInvitesByOrganization(ctx, org.ID)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	out := make([]invite, 0, len(rows))
	for _, i := range rows {
		out = append(out, toInvite(i))
	}
	return &invitesOutput{Body: invites{Invites: out}}, nil
}

// deleteInvite revokes an invite so its token stops working, which only a
// manager may.
func (h *Handlers) deleteInvite(ctx context.Context, in *idInput) (*okOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can revoke invites")
	}
	inv, err := h.queries.GetInvite(ctx, in.ID)
	if errors.Is(err, sql.ErrNoRows) || err == nil && inv.OrganizationID != org.ID {
		return nil, errorf(http.StatusNotFound, "invite not found")
	}
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	if err := h.queries.DeleteInvite(ctx, in.ID); err != nil {
		return nil, h.internalError(ctx, err)
	}
	return okResult, nil
}

// invitePreview is what the /invite/{token} page shows before the visitor
// logs in.
type invitePreview struct {
	// Valid is false for an accepted or expired invite.
	Valid              bool   `json:"valid"`
	OrganizationName   string `json:"organizationName"`
	OrganizationDomain string `json:"organizationDomain"`
	InvitedBy          string `json:"invitedBy"`
	Role               string `json:"role" enum:"owner,admin,network_admin,it_admin,auditor,member"`
}

type invitePreviewOutput struct{ Body invitePreview }

type invitePreviewInput struct {
	Token string `path:"token"`
}

// getInvitePreview is public, so the accept page can show the invite
// before the visitor logs in.
func (h *Handlers) getInvitePreview(ctx context.Context, in *invitePreviewInput) (*invitePreviewOutput, error) {
	inv, err := h.queries.GetInviteByToken(ctx, in.Token)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errorf(http.StatusNotFound, "invite not found")
	}
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	org, err := h.queries.GetOrganization(ctx, inv.OrganizationID)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	invitedBy := ""
	if inviter, err := h.queries.GetUserByID(ctx, inv.CreatedBy); err == nil {
		invitedBy = inviter.Name
	}
	return &invitePreviewOutput{Body: invitePreview{
		Valid:              !inv.AcceptedAt.Valid && inv.ExpiresAt.After(time.Now()),
		OrganizationName:   org.Subdomain,
		OrganizationDomain: org.Subdomain + "." + h.baseDomain,
		InvitedBy:          invitedBy,
		Role:               inv.Role,
	}}, nil
}
