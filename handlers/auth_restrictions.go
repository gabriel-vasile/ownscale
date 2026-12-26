package handlers

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/tailscale/hujson"

	"github.com/gabriel-vasile/ownscale/orgs"
)

// maxAuthRestrictionsNotesLen bounds the stored auth restrictions notes,
// which are free text with no other structural validation.
const maxAuthRestrictionsNotesLen = 10_000

// authRestrictions is the OIDC login allowlist, as decoded from or
// encoded to orgs.OrgService's stored HuJSON representation.
type authRestrictions struct {
	Domains []string `json:"domains"`
	Groups  []string `json:"groups"`
	Users   []string `json:"users"`
}

// GetAuthRestrictions handles GET /api/auth-restrictions. It returns the
// caller's organization's stored OIDC login allowlist and notes, plus
// whether the caller can edit them (owner/admin, mirroring
// GetAccessControlPolicy's canManage).
func (h *Handlers) GetAuthRestrictions(w http.ResponseWriter, r *http.Request) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return
	}

	content, err := h.orgs.ForOrg(org).GetAuthRestrictions(r.Context())
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	val, err := hujson.Parse([]byte(content))
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	val.Standardize()
	var restrictions authRestrictions
	if err := json.Unmarshal(val.Pack(), &restrictions); err != nil {
		h.serverError(w, r, err)
		return
	}

	notes, err := h.orgs.ForOrg(org).GetAuthRestrictionsNotes(r.Context())
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	h.writeJSON(w, http.StatusOK, map[string]any{
		"domains":   restrictions.Domains,
		"groups":    restrictions.Groups,
		"users":     restrictions.Users,
		"notes":     notes,
		"canManage": isManager(caller.Role),
	})
}

// UpdateAuthRestrictions handles PUT /api/auth-restrictions. Only an
// owner/admin may edit the OIDC login allowlist and its notes.
func (h *Handlers) UpdateAuthRestrictions(w http.ResponseWriter, r *http.Request) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can edit authentication restrictions")
		return
	}

	var req struct {
		authRestrictions
		Notes string `json:"notes"`
	}
	if !h.decodeJSONBody(w, r, &req) {
		return
	}
	if len(req.Notes) > maxAuthRestrictionsNotesLen {
		h.writeError(w, http.StatusBadRequest, "notes are too long")
		return
	}

	content, err := json.Marshal(req.authRestrictions)
	if err != nil {
		h.serverError(w, r, err)
		return
	}

	orgService := h.orgs.ForOrg(org)
	err = orgService.SetAuthRestrictions(r.Context(), string(content))
	// Because headscale got restarted, funnel machine keeps connections to the old one.
	h.funnel.Evict(org.Subdomain)
	if err != nil {
		if invalid, ok := errors.AsType[*orgs.InvalidConfigError](err); ok {
			h.writeError(w, http.StatusBadRequest, invalid.Error())
			return
		}
		h.serverError(w, r, err)
		return
	}
	if err := orgService.SetAuthRestrictionsNotes(r.Context(), req.Notes); err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
