package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// getAccessControlPolicy returns the organization's headscale ACL policy
// (HuJSON). orgs.Service seeds a default policy, so an empty one is what
// headscale really has.
func (h *Handlers) getAccessControlPolicy(ctx context.Context, _ *struct{}) (*hujsonDocumentOutput, error) {
	caller, ok := auth.UserFromContext(ctx)
	if !ok {
		return nil, errorf(http.StatusUnauthorized, "unauthenticated")
	}
	client, _ := headscaleFromContext(ctx)
	content, err := client.GetPolicy(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	return &hujsonDocumentOutput{Body: hujsonDocument{Content: content, CanManage: isManager(caller.Role)}}, nil
}

// policyEditor returns the headscale client of a caller who may edit the
// policy, once content parses as HuJSON.
func policyEditor(ctx context.Context, content string) (*hscl.Client, error) {
	caller, ok := auth.UserFromContext(ctx)
	if !ok {
		return nil, errorf(http.StatusUnauthorized, "unauthenticated")
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can edit the access control policy")
	}
	if err := parseHuJSON(content); err != nil {
		return nil, err
	}
	client, _ := headscaleFromContext(ctx)
	return client, nil
}

// updateAccessControlPolicy replaces the ACL policy. A policy headscale
// rejects, e.g. for bad tag or user references, answers 400.
func (h *Handlers) updateAccessControlPolicy(ctx context.Context, in *hujsonInput) (*okOutput, error) {
	client, err := policyEditor(ctx, in.Body.Content)
	if err != nil {
		return nil, err
	}
	if err := client.SetPolicy(ctx, in.Body.Content); err != nil {
		return nil, h.policyError(ctx, err)
	}
	return okResult, nil
}

// checkAccessControlPolicy validates a policy and runs its "tests" against
// the organization's current users and machines without saving it.
func (h *Handlers) checkAccessControlPolicy(ctx context.Context, in *hujsonInput) (*okOutput, error) {
	client, err := policyEditor(ctx, in.Body.Content)
	if err != nil {
		return nil, err
	}
	if err := client.CheckPolicy(ctx, in.Body.Content); err != nil {
		return nil, h.policyError(ctx, err)
	}
	return okResult, nil
}

// policyError answers 400 with headscale's own reason when it rejected the
// policy, and 500 for any other failure.
func (h *Handlers) policyError(ctx context.Context, err error) error {
	if perr, ok := errors.AsType[*hscl.PolicyError](err); ok {
		return errorf(http.StatusBadRequest, "%s", perr.Reason)
	}
	return h.internalError(ctx, err)
}
