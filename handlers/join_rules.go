package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/markbates/goth"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

// company identifies the company behind a login or a join rule.
type company struct {
	domain string
	// tenantID is only known for Microsoft.
	tenantID string
}

func (c company) is(other company) bool {
	if c.tenantID != "" && other.tenantID != "" {
		return c.tenantID == other.tenantID
	}
	return c.domain != "" && c.domain == other.domain
}

func companyOfUser(u sqlcgen.User) company {
	return company{domain: u.JoinKey, tenantID: u.TenantID}
}

func companyOfRule(r sqlcgen.OrgJoinRule) company {
	return company{domain: r.MatchValue, tenantID: r.TenantID}
}

// loginCompany returns the company a login proves, matched against join
// rules, or an empty one if it proves none. Email domains alone aren't
// trusted: a Google account can have any verified address, so Google uses the
// Workspace domain (hd), which consumer accounts don't have. A Microsoft
// tenant can give its users any email address, so Microsoft uses the tenant
// and the sign-in name, at a domain the tenant verified.
func loginCompany(u goth.User) company {
	switch {
	case u.Provider == auth.GoogleProviderName:
		hd, _ := u.RawData["hd"].(string)
		return company{domain: strings.ToLower(hd)}
	case auth.IsUpstreamOIDCProvider(u.Provider):
		if verified, _ := u.RawData["email_verified"].(bool); !verified {
			return company{}
		}
		return company{domain: companyDomain(u.Email)}
	case u.Provider == auth.MicrosoftProviderName:
		tenantID, _ := u.RawData[auth.MicrosoftTenantKey].(string)
		if tenantID == "" || tenantID == auth.MicrosoftPersonalTenantID {
			return company{}
		}
		name, _ := u.RawData["userPrincipalName"].(string)
		domain := companyDomain(name)
		// #EXT# marks a tenant's guests, who aren't the company's people.
		if domain == "" || strings.Contains(strings.ToUpper(name), "#EXT#") {
			return company{}
		}
		return company{domain: domain, tenantID: tenantID}
	}
	return company{}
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

// claimableDomain returns the domain to name caller's auto-join rule after in
// the organization with owner and rules, or "" if they can't have one. Caller
// must be at the owner's company, so an organization owned by a personal
// account can't take in a company's people. If a rule already lets in
// caller's company, it's that rule's.
func claimableDomain(caller, owner sqlcgen.User, rules []sqlcgen.OrgJoinRule) string {
	if !companyOfUser(caller).is(companyOfUser(owner)) {
		return ""
	}
	for _, r := range rules {
		if r.Provider == caller.Provider && companyOfRule(r).is(companyOfUser(caller)) {
			return r.MatchValue
		}
	}
	return owner.JoinKey
}

// dropOtherCompaniesRules turns off auto-join in owner's organization for
// companies that aren't owner's.
func dropOtherCompaniesRules(ctx context.Context, q *sqlcgen.Queries, owner sqlcgen.User) error {
	rules, err := q.ListJoinRulesByOrganization(ctx, owner.OrganizationID)
	if err != nil {
		return err
	}
	for _, r := range rules {
		if companyOfRule(r).is(companyOfUser(owner)) {
			continue
		}
		if _, err := q.DeleteJoinRule(ctx, sqlcgen.DeleteJoinRuleParams{
			OrganizationID: r.OrganizationID,
			Provider:       r.Provider,
			MatchValue:     r.MatchValue,
		}); err != nil {
			return err
		}
	}
	return nil
}

// joinRulesAndOwner returns orgID's join rules and owner, who is empty if it
// has none.
func (h *Handlers) joinRulesAndOwner(ctx context.Context, orgID string) (rules []sqlcgen.OrgJoinRule, owner sqlcgen.User, err error) {
	rules, err = h.queries.ListJoinRulesByOrganization(ctx, orgID)
	if err != nil {
		return nil, sqlcgen.User{}, err
	}
	owner, err = h.queries.GetOrganizationOwner(ctx, orgID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, sqlcgen.User{}, err
	}
	return rules, owner, nil
}

// ListJoinRules handles GET /api/join-rules. Managers only. claimable is
// the rule the caller may add, see claimableDomain.
func (h *Handlers) ListJoinRules(w http.ResponseWriter, r *http.Request) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can manage auto-join")
		return
	}
	rows, owner, err := h.joinRulesAndOwner(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	rules := make([]joinRule, 0, len(rows))
	for _, row := range rows {
		rules = append(rules, toJoinRule(row))
	}
	var claimable *joinRule
	if domain := claimableDomain(*caller, owner, rows); domain != "" {
		claimable = &joinRule{Provider: caller.Provider, Domain: domain}
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"rules":       rules,
		"claimable":   claimable,
		"ownerDomain": owner.JoinKey,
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
	rules, owner, err := h.joinRulesAndOwner(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	domain := claimableDomain(*caller, owner, rules)
	if domain == "" {
		h.writeError(w, http.StatusForbidden, "auto-join is only available for the company of the organization's owner")
		return
	}
	for _, r := range rules {
		if r.Provider == caller.Provider && r.MatchValue == domain {
			h.writeJSON(w, http.StatusOK, map[string]any{"rule": toJoinRule(r)})
			return
		}
	}
	rule, err := h.queries.CreateJoinRule(r.Context(), sqlcgen.CreateJoinRuleParams{
		Provider:       caller.Provider,
		MatchValue:     domain,
		TenantID:       caller.TenantID,
		OrganizationID: org.ID,
		Role:           RoleMember,
	})
	if errors.Is(err, sql.ErrNoRows) {
		h.writeError(w, http.StatusConflict, "another organization already uses auto-join for "+domain)
		return
	}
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
	// It may have disconnected the company directory.
	h.orgs.SyncPolicy(r.Context(), org)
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
