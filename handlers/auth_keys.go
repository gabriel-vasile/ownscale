package handlers

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// authKeys is the organization's pre-authentication keys as the caller
// sees them.
type authKeys struct {
	// AuthKeys holds only the caller's own keys for members.
	AuthKeys []hscl.PreAuthKey `json:"authKeys" nullable:"false"`
	// Users are the headscale users, for filtering.
	Users []hscl.User `json:"users" nullable:"false"`
	// AssignableUsers are the members the caller may create keys for.
	AssignableUsers []assignableUser `json:"assignableUsers" nullable:"false"`
	CanManage       bool             `json:"canManage"`
}

type authKeysOutput struct{ Body authKeys }

func (h *Handlers) listAuthKeys(ctx context.Context, _ *struct{}) (*authKeysOutput, error) {
	client, _ := headscaleFromContext(ctx)
	caller, _ := auth.UserFromContext(ctx)

	assignable, err := h.assignableUsers(ctx, caller)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	keys, err := client.ListPreAuthKeys(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	users, err := client.ListUsers(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}

	canManage := caller != nil && isManager(caller.Role)
	if !canManage {
		keys = slices.DeleteFunc(keys, func(k hscl.PreAuthKey) bool {
			return caller == nil || k.User == nil || !ownsHeadscaleUser(caller, k.User.ID)
		})
	}
	return &authKeysOutput{Body: authKeys{
		AuthKeys:        keys,
		Users:           users,
		AssignableUsers: assignable,
		CanManage:       canManage,
	}}, nil
}

// createAuthKeyInput sets either MemberID, the member owning the key, or
// ACLTags, for a "tag only" key with no owning user.
type createAuthKeyInput struct {
	Body struct {
		MemberID string   `json:"memberId,omitempty"`
		ACLTags  []string `json:"aclTags,omitempty"`
		// The maximum keeps the lifetime far from overflowing time.Duration,
		// which would put the expiration in the past.
		ExpiryDays int  `json:"expiryDays" minimum:"1" maximum:"36500"`
		Reusable   bool `json:"reusable"`
		Ephemeral  bool `json:"ephemeral"`
	}
}

// createdAuthKey is a new pre-authentication key, whose secret is only
// shown now.
type createdAuthKey struct {
	AuthKey hscl.PreAuthKey `json:"authKey"`
}

type createdAuthKeyOutput struct{ Body createdAuthKey }

// createAuthKey creates a pre-authentication key. Members may only create
// untagged keys for themselves.
func (h *Handlers) createAuthKey(ctx context.Context, in *createAuthKeyInput) (*createdAuthKeyOutput, error) {
	client, org := headscaleFromContext(ctx)
	req := in.Body
	if strings.TrimSpace(req.MemberID) == "" && len(req.ACLTags) == 0 {
		return nil, errorf(http.StatusBadRequest, "either memberId or aclTags is required")
	}
	if caller, _ := auth.UserFromContext(ctx); caller == nil || !isManager(caller.Role) {
		if caller == nil || req.MemberID != caller.ID || len(req.ACLTags) > 0 {
			return nil, errorf(http.StatusForbidden, "you can only create untagged keys for yourself")
		}
	}
	// headscale refuses a key with a tag the policy has no owner for.
	if len(req.ACLTags) > 0 {
		if err := ensureTagOwners(ctx, client, req.ACLTags); err != nil {
			return nil, errorf(http.StatusBadRequest, "failed to update ACL policy for new tags: %s", err.Error())
		}
	}
	var hsUserID string
	if req.MemberID != "" {
		hsUser, err := h.memberHSUser(ctx, client, org, req.MemberID)
		if err != nil {
			return nil, err
		}
		hsUserID = hsUser.ID
	}

	key, err := client.CreatePreAuthKey(ctx, hscl.CreatePreAuthKeyParams{
		UserID:     hsUserID,
		Reusable:   req.Reusable,
		Ephemeral:  req.Ephemeral,
		Expiration: time.Now().Add(time.Duration(req.ExpiryDays) * 24 * time.Hour),
		ACLTags:    req.ACLTags,
	})
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	return &createdAuthKeyOutput{Body: createdAuthKey{AuthKey: key}}, nil
}

// idInput is the input of an operation on the object with ID.
type idInput struct {
	ID string `path:"id"`
}

// revokeAuthKey stops a key from working; headscale keeps listing it as
// revoked for a while.
func (h *Handlers) revokeAuthKey(ctx context.Context, in *idInput) (*okOutput, error) {
	client, _ := headscaleFromContext(ctx)
	if err := h.keyAccess(ctx, client, in.ID); err != nil {
		return nil, err
	}
	if err := client.RevokePreAuthKey(ctx, in.ID); err != nil {
		return nil, h.internalError(ctx, err)
	}
	return okResult, nil
}

// keyAccess answers 403 unless the caller is a manager or owns pre-auth
// key id.
func (h *Handlers) keyAccess(ctx context.Context, client *hscl.Client, id string) error {
	caller, ok := auth.UserFromContext(ctx)
	if !ok {
		return errorf(http.StatusUnauthorized, "unauthenticated")
	}
	if isManager(caller.Role) {
		return nil
	}
	keys, err := client.ListPreAuthKeys(ctx)
	if err != nil {
		return h.internalError(ctx, err)
	}
	for _, k := range keys {
		if k.ID == id && k.User != nil && ownsHeadscaleUser(caller, k.User.ID) {
			return nil
		}
	}
	return errorf(http.StatusForbidden, "you can only manage your own pre-auth keys")
}
