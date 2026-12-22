package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/markbates/goth"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

// joinKey returns the company a login proves, matched against join rules,
// or "" if it proves none. Email domains alone aren't trusted: a Google
// account can have any verified address, so Google uses the Workspace
// domain (hd), which consumer accounts don't have.
func joinKey(u goth.User) string {
	switch u.Provider {
	case "google":
		hd, _ := u.RawData["hd"].(string)
		return strings.ToLower(hd)
	case auth.UpstreamProviderName:
		if verified, _ := u.RawData["email_verified"].(bool); !verified {
			return ""
		}
		at := strings.LastIndexByte(u.Email, '@')
		if at < 0 {
			return ""
		}
		return strings.ToLower(u.Email[at+1:])
	}
	return ""
}

// joinRule is the JSON shape of an org_join_rules row.
type joinRule struct {
	Provider  string `json:"provider"`
	Domain    string `json:"domain"`
	Role      string `json:"role,omitempty"`
	CreatedAt string `json:"createdAt,omitempty"`
}

func toJoinRule(r sqlcgen.OrgJoinRule) joinRule {
	return joinRule{
		Provider:  r.Provider,
		Domain:    r.MatchValue,
		Role:      r.Role,
		CreatedAt: r.CreatedAt.Format(time.RFC3339),
	}
}

// ListJoinRules handles GET /api/join-rules. Managers only. claimable is
// the rule the caller may add: only their own login's company, so nobody
// can claim a domain they don't belong to.
func (h *Handlers) ListJoinRules(w http.ResponseWriter, r *http.Request) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can manage auto-join")
		return
	}
	rows, err := h.queries.ListJoinRulesByOrganization(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	rules := make([]joinRule, 0, len(rows))
	for _, row := range rows {
		rules = append(rules, toJoinRule(row))
	}
	var claimable *joinRule
	if caller.JoinKey != "" {
		claimable = &joinRule{Provider: caller.Provider, Domain: caller.JoinKey}
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"rules":     rules,
		"claimable": claimable,
	})
}

// CreateJoinRule handles POST /api/join-rules. Managers only. It lets
// anyone whose login proves the same company as the caller's sign up into
// the caller's organization, pending approval.
func (h *Handlers) CreateJoinRule(w http.ResponseWriter, r *http.Request) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can manage auto-join")
		return
	}
	if caller.JoinKey == "" {
		h.writeError(w, http.StatusBadRequest, "your login doesn't identify a company domain")
		return
	}
	existing, err := h.queries.GetJoinRule(r.Context(), sqlcgen.GetJoinRuleParams{
		Provider:   caller.Provider,
		MatchValue: caller.JoinKey,
	})
	switch {
	case err == nil && existing.OrganizationID == org.ID:
		h.writeJSON(w, http.StatusOK, map[string]any{"rule": toJoinRule(existing)})
		return
	case err == nil:
		h.writeError(w, http.StatusConflict, "another organization already uses auto-join for "+caller.JoinKey)
		return
	case !errors.Is(err, sql.ErrNoRows):
		h.serverError(w, r, err)
		return
	}
	rule, err := h.queries.CreateJoinRule(r.Context(), sqlcgen.CreateJoinRuleParams{
		Provider:       caller.Provider,
		MatchValue:     caller.JoinKey,
		OrganizationID: org.ID,
		Role:           RoleMember,
	})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusCreated, map[string]any{"rule": toJoinRule(rule)})
}

// DeleteJoinRule handles DELETE /api/join-rules/{provider}/{domain}.
// Managers only. Members who already joined stay.
func (h *Handlers) DeleteJoinRule(w http.ResponseWriter, r *http.Request) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can manage auto-join")
		return
	}
	n, err := h.queries.DeleteJoinRule(r.Context(), sqlcgen.DeleteJoinRuleParams{
		OrganizationID: org.ID,
		Provider:       r.PathValue("provider"),
		MatchValue:     r.PathValue("domain"),
	})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if n == 0 {
		h.writeError(w, http.StatusNotFound, "auto-join rule not found")
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}
