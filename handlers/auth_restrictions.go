package handlers

import (
	"context"
	"net/http"

	"github.com/tailscale/hujson"
)

// hujsonDocument is a HuJSON document as the caller sees it.
type hujsonDocument struct {
	Content   string `json:"content"`
	CanManage bool   `json:"canManage"`
}

type hujsonDocumentOutput struct{ Body hujsonDocument }

// hujsonInput is a request carrying a HuJSON document.
type hujsonInput struct {
	Body struct {
		Content string `json:"content"`
	}
}

// parseHuJSON answers 400 for content that isn't HuJSON.
func parseHuJSON(content string) error {
	if _, err := hujson.Parse([]byte(content)); err != nil {
		return errorf(http.StatusBadRequest, "invalid HuJSON: %s", err.Error())
	}
	return nil
}

// getAuthRestrictions returns the caller's organization's OIDC login
// allowlist (HuJSON).
func (h *Handlers) getAuthRestrictions(ctx context.Context, _ *struct{}) (*hujsonDocumentOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	content, err := h.orgs.ForOrg(org).GetAuthRestrictions(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	return &hujsonDocumentOutput{Body: hujsonDocument{Content: content, CanManage: isManager(caller.Role)}}, nil
}

// updateAuthRestrictions replaces the OIDC login allowlist, which only an
// owner or admin may do.
func (h *Handlers) updateAuthRestrictions(ctx context.Context, in *hujsonInput) (*okOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can edit authentication restrictions")
	}
	if err := parseHuJSON(in.Body.Content); err != nil {
		return nil, err
	}
	err = h.orgs.ForOrg(org).SetAuthRestrictions(ctx, in.Body.Content)
	// Because headscale got restarted, funnel machine keeps connections to the old one.
	h.funnel.Evict(org.Subdomain)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	return okResult, nil
}
