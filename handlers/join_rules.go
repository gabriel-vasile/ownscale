package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/markbates/goth"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

// joinKey returns the company a login proves, matched against join rules,
// or "" if it proves none. Email domains alone aren't trusted: a Google
// account can have any verified address, so Google uses the Workspace
// domain (hd), which consumer accounts don't have. A Microsoft tenant can
// give its users any email address, so Microsoft uses the sign-in name, at a
// domain the tenant verified.
func joinKey(u goth.User) string {
	switch {
	case u.Provider == "google":
		hd, _ := u.RawData["hd"].(string)
		return strings.ToLower(hd)
	case auth.IsUpstreamOIDCProvider(u.Provider):
		if verified, _ := u.RawData["email_verified"].(bool); !verified {
			return ""
		}
		return companyDomain(u.Email)
	case u.Provider == auth.MicrosoftProviderName:
		domain := microsoftDomain(u)
		verified, _ := u.RawData[verifiedDomainsKey].([]string)
		if slices.ContainsFunc(verified, func(d string) bool { return strings.EqualFold(d, domain) }) {
			return domain
		}
	}
	return ""
}

// companyDomain returns the domain of address, or "" if it has none or
// anyone can get an address there.
func companyDomain(address string) string {
	at := strings.LastIndexByte(address, '@')
	if at < 0 {
		return ""
	}
	domain := strings.ToLower(address[at+1:])
	if isPublicDomain(domain) {
		return ""
	}
	return domain
}

// verifiedDomainsKey is where addVerifiedDomains stores the domains in a
// user's RawData.
const verifiedDomainsKey = "verifiedDomains"

// microsoftDomain returns the company domain of u's sign-in name, which
// proves nothing until it's found among their tenant's verified domains.
func microsoftDomain(u goth.User) string {
	name, _ := u.RawData["userPrincipalName"].(string)
	domain := companyDomain(name)
	// Microsoft's own domain, which every tenant and its guests have.
	if strings.HasSuffix(domain, ".onmicrosoft.com") {
		return ""
	}
	return domain
}

// addVerifiedDomains adds what joinKey needs to know about a Microsoft
// login. It fails if Microsoft can't tell, as someone taken for having no
// company would get an organization of their own instead of their company's.
func (h *Handlers) addVerifiedDomains(ctx context.Context, u goth.User) error {
	if u.Provider != auth.MicrosoftProviderName || microsoftDomain(u) == "" {
		return nil
	}
	domains, err := auth.MicrosoftVerifiedDomains(ctx, h.graphURL, u.AccessToken)
	if err != nil {
		return err
	}
	u.RawData[verifiedDomainsKey] = domains
	return nil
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

// ownerDomain returns the company domain of orgID's owner, or "" if their
// login proves none. An organization's company is its owner's, so one owned
// by a personal account can't take in a company's people.
func (h *Handlers) ownerDomain(ctx context.Context, orgID string) (string, error) {
	owner, err := h.queries.GetOrganizationOwner(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return owner.JoinKey, err
}

// ListJoinRules handles GET /api/join-rules. Managers only. claimable is
// the rule the caller may add: their own login's company, if it's also the
// owner's.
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
	ownerDomain, err := h.ownerDomain(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	var claimable *joinRule
	if caller.JoinKey != "" && caller.JoinKey == ownerDomain {
		claimable = &joinRule{Provider: caller.Provider, Domain: caller.JoinKey}
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"rules":       rules,
		"claimable":   claimable,
		"ownerDomain": ownerDomain,
	})
}

// CreateJoinRule handles POST /api/join-rules. Managers only. It lets
// anyone whose login proves the same company as the caller's sign up into
// the caller's organization, pending approval. The company must also be the
// owner's.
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
	ownerDomain, err := h.ownerDomain(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if caller.JoinKey != ownerDomain {
		h.writeError(w, http.StatusForbidden, "auto-join is only available for the company of the organization's owner")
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
// Managers only. Members who already joined stay. It also disconnects the
// company directory if no rule is left for its login provider.
func (h *Handlers) DeleteJoinRule(w http.ResponseWriter, r *http.Request) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can manage auto-join")
		return
	}
	n, err := h.deleteJoinRule(r.Context(), sqlcgen.DeleteJoinRuleParams{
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

func (h *Handlers) deleteJoinRule(ctx context.Context, params sqlcgen.DeleteJoinRuleParams) (int64, error) {
	q, commit, rollback, err := h.queries.StartTx(ctx)
	if err != nil {
		return 0, err
	}
	defer rollback()
	n, err := q.DeleteJoinRule(ctx, params)
	if err != nil || n == 0 {
		return 0, err
	}
	if err := dropUnusedDirectory(ctx, q, params.OrganizationID); err != nil {
		return 0, err
	}
	return n, commit()
}
