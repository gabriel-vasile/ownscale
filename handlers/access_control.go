package handlers

import (
	"errors"
	"net/http"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/tailscale/hujson"
)

// GetAccessControlPolicy handles GET /api/access-control. It returns the
// caller's organization's ACL policy (HuJSON), plus whether the caller can
// edit it (owner/admin, mirroring ListMembers' canManage). Those who can also
// get what is wrong with it now that groups or machines changed.
func (h *Handlers) GetAccessControlPolicy(w http.ResponseWriter, r *http.Request) {
	caller, ok := auth.UserFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	_, org := headscaleClientFromContext(r)

	content, err := h.orgs.Policy(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	warnings := []string{}
	if isManager(caller.Role) {
		if warnings, err = h.orgs.PolicyWarnings(r.Context(), org); err != nil {
			h.serverError(w, r, err)
			return
		}
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"content":   content,
		"canManage": isManager(caller.Role),
		"warnings":  warnings,
	})
}

// UpdateAccessControlPolicy handles PUT /api/access-control. Only an
// owner/admin may edit the ACL policy. content is validated as HuJSON
// before anything is sent to headscale, so a malformed policy is rejected
// with a 400 and a parser error message; headscale itself may still reject
// a syntactically valid policy (e.g. bad tag/user references), which is
// also surfaced as a 400 rather than a 500. RequireHeadscaleClient guarantees
// the org's headscale client is resolved.
func (h *Handlers) UpdateAccessControlPolicy(w http.ResponseWriter, r *http.Request) {
	caller, ok := auth.UserFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can edit the access control policy")
		return
	}
	_, org := headscaleClientFromContext(r)

	var req struct {
		Content string `json:"content"`
	}
	if !h.decodeJSONBody(w, r, &req) {
		return
	}
	if _, err := hujson.Parse([]byte(req.Content)); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid HuJSON: "+err.Error())
		return
	}

	if err := h.orgs.SetPolicy(r.Context(), org, req.Content); err != nil {
		h.writePolicyError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// CheckAccessControlPolicy handles POST /api/access-control/check. It
// validates content and runs its "tests" against the organization's current
// users and machines without saving, returning headscale's reason as a 400
// when the policy is rejected.
func (h *Handlers) CheckAccessControlPolicy(w http.ResponseWriter, r *http.Request) {
	caller, ok := auth.UserFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can edit the access control policy")
		return
	}
	_, org := headscaleClientFromContext(r)

	var req struct {
		Content string `json:"content"`
	}
	if !h.decodeJSONBody(w, r, &req) {
		return
	}
	if _, err := hujson.Parse([]byte(req.Content)); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid HuJSON: "+err.Error())
		return
	}
	if err := h.orgs.CheckPolicy(r.Context(), org, req.Content); err != nil {
		h.writePolicyError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// writePolicyError answers a 400 with headscale's own reason when it rejected
// the policy, and a 500 for any other failure.
func (h *Handlers) writePolicyError(w http.ResponseWriter, r *http.Request, err error) {
	if perr, ok := errors.AsType[*hscl.PolicyError](err); ok {
		h.writeError(w, http.StatusBadRequest, perr.Reason)
		return
	}
	h.serverError(w, r, err)
}
