package handlers

import (
	"cmp"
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

// company is the company a login proves.
type company struct {
	// key is matched against join rules. Domains, used by Google and SSO,
	// and Microsoft tenant IDs never look alike.
	key string
	// name is what people are shown.
	name string
}

// companyOf returns the company u's login proves, or a zero company if it
// proves none. Email domains alone aren't trusted: a Google account can have
// any verified address, so Google uses the Workspace domain (hd), which
// consumer accounts don't have. Microsoft admins can give users any address,
// so Microsoft uses the tenant.
func companyOf(u goth.User) company {
	if u.Provider == auth.MicrosoftProviderName {
		tenant, _ := u.RawData[auth.MicrosoftTenantKey].(string)
		if tenant == "" || tenant == auth.MicrosoftPersonalTenant {
			return company{}
		}
		// Unlike the address, a sign-in name's domain belongs to the tenant.
		signInName, _ := u.RawData[auth.MicrosoftSignInNameKey].(string)
		return company{key: tenant, name: cmp.Or(emailDomain(signInName), tenant)}
	}
	domain := companyDomain(u)
	return company{key: domain, name: domain}
}

// emailDomain returns the lowercase domain of email, or "" if it has none.
func emailDomain(email string) string {
	at := strings.LastIndexByte(email, '@')
	if at < 0 {
		return ""
	}
	return strings.ToLower(email[at+1:])
}

func companyDomain(u goth.User) string {
	switch u.Provider {
	case auth.GoogleProviderName:
		hd, _ := u.RawData["hd"].(string)
		return strings.ToLower(hd)
	case auth.UpstreamProviderName:
		if verified, _ := u.RawData["email_verified"].(bool); !verified {
			return ""
		}
		domain := emailDomain(u.Email)
		if isPublicDomain(domain) {
			return ""
		}
		return domain
	}
	return ""
}

// joinRule is the JSON shape of an org_join_rules row.
type joinRule struct {
	Provider string `json:"provider"`
	// Key identifies the company to the provider, and Company names it.
	Key       string `json:"key"`
	Company   string `json:"company"`
	Role      string `json:"role,omitempty"`
	CreatedAt string `json:"createdAt,omitempty"`
}

func toJoinRule(r sqlcgen.OrgJoinRule) joinRule {
	return joinRule{
		Provider:  r.Provider,
		Key:       r.MatchValue,
		Company:   r.CompanyName,
		Role:      r.Role,
		CreatedAt: r.CreatedAt.Format(time.RFC3339),
	}
}

// ownerCompany returns the company of orgID's owner, or a zero company if
// their login proves none. An organization's company is its owner's, so one owned
// by a personal account can't take in a company's people.
func (h *Handlers) ownerCompany(ctx context.Context, orgID string) (company, error) {
	owner, err := h.queries.GetOrganizationOwner(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return company{}, nil
	}
	return company{key: owner.JoinKey, name: owner.CompanyName}, err
}

// ListJoinRules handles GET /api/join-rules. Managers only. claimable is
// the rule the caller may add: their own login's company, if it's also the
// owner's. github is whether they can connect a GitHub organization instead.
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
	owner, err := h.ownerCompany(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	var claimable *joinRule
	if caller.JoinKey != "" && caller.JoinKey == owner.key {
		claimable = &joinRule{Provider: caller.Provider, Key: caller.JoinKey, Company: caller.CompanyName}
	}
	canConnectGitHub, err := h.canConnectGitHub(r.Context(), org.ID, rows)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"github":       canConnectGitHub,
		"rules":        rules,
		"claimable":    claimable,
		"ownerCompany": owner.name,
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
		h.writeError(w, http.StatusBadRequest, "your login doesn't identify a company")
		return
	}
	owner, err := h.ownerCompany(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	if caller.JoinKey != owner.key {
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
		h.writeError(w, http.StatusConflict, "another organization already uses auto-join for "+existing.CompanyName)
		return
	case !errors.Is(err, sql.ErrNoRows):
		h.serverError(w, r, err)
		return
	}
	rule, err := h.queries.CreateJoinRule(r.Context(), sqlcgen.CreateJoinRuleParams{
		Provider:       caller.Provider,
		MatchValue:     caller.JoinKey,
		CompanyName:    caller.CompanyName,
		OrganizationID: org.ID,
		Role:           RoleMember,
	})
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusCreated, map[string]any{"rule": toJoinRule(rule)})
}

// DeleteJoinRule handles DELETE /api/join-rules/{provider}/{key}.
// Managers only. Members who already joined stay. It also disconnects the
// directory of that company.
func (h *Handlers) DeleteJoinRule(w http.ResponseWriter, r *http.Request) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can manage auto-join")
		return
	}
	var n int64
	err := h.revokingDropped(r.Context(), org.ID, func() (err error) {
		n, err = h.deleteJoinRule(r.Context(), sqlcgen.DeleteJoinRuleParams{
			OrganizationID: org.ID,
			Provider:       r.PathValue("provider"),
			MatchValue:     r.PathValue("key"),
		})
		return err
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
