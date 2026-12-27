package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

const pendingSignUpCookie = "__Host-ownscale_signup"
const pendingSignUpTTL = 10 * time.Minute
const maxPendingSignUps = 10_000

// joinPath is the console page asking whether to join. Must match the route
// in frontend/src/App.tsx.
const joinPath = "/join"

const (
	signUpChoiceJoin   = "join"
	signUpChoiceNewOrg = "new-org"
)

const errSignUpExpiredMessage = "this sign-up has expired, sign in again"

var errJoinRuleGone = errors.New("join rule no longer applies")

// pendingSignUp is a first login that matched a join rule. No account exists
// until the person chooses between that organization and their own.
type pendingSignUp struct {
	params sqlcgen.CreateUserParams
	// rules are the ones they were shown, so a rule that changes hands
	// meanwhile can't send them to another organization. Only GitHub logins
	// match several.
	rules []sqlcgen.OrgJoinRule
}

// matchingJoinRules returns the join rules matching params' login, which gave
// accessToken.
func (h *Handlers) matchingJoinRules(ctx context.Context, params sqlcgen.CreateUserParams, accessToken string) ([]sqlcgen.OrgJoinRule, error) {
	keys := []string{params.JoinKey}
	if params.Provider == auth.GitHubProviderName && h.github != nil {
		orgs, err := h.github.Organizations(ctx, accessToken)
		if err != nil {
			return nil, err
		}
		keys = nil
		for _, org := range orgs {
			keys = append(keys, strconv.FormatInt(org.ID, 10))
		}
	}
	var rules []sqlcgen.OrgJoinRule
	for _, key := range keys {
		if key == "" {
			continue
		}
		rule, err := h.queries.GetJoinRule(ctx, sqlcgen.GetJoinRuleParams{Provider: params.Provider, MatchValue: key})
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, err
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func setPendingSignUpCookie(w http.ResponseWriter, tok string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     pendingSignUpCookie,
		Value:    tok,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

func pendingSignUpToken(r *http.Request) string {
	c, err := r.Cookie(pendingSignUpCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

// askToJoin sets p aside and sends the browser to the page where the person
// chooses.
func (h *Handlers) askToJoin(w http.ResponseWriter, r *http.Request, p pendingSignUp) {
	tok, err := h.pendingSignUps.save(p)
	if errors.Is(err, errStoreFull) {
		h.logger.Warn("pending sign-up store full")
		h.writeError(w, http.StatusServiceUnavailable, "too many sign-ups in progress, try again in a moment")
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	setPendingSignUpCookie(w, tok, int(pendingSignUpTTL.Seconds()))
	http.Redirect(w, r, joinPath, http.StatusSeeOther)
}

// pendingSignUpOwner is how an organization's owner is shown to someone
// deciding whether to join it.
type pendingSignUpOwner struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	// EmailVerified is whether the owner's login provider vouched for Email.
	EmailVerified bool `json:"emailVerified"`
}

// pendingSignUpOrganization is an organization someone signing up may join.
type pendingSignUpOrganization struct {
	ID      string `json:"id"`
	Company string `json:"company"`
	// Approved is whether they can join without waiting for approval.
	Approved bool                 `json:"approved"`
	Domain   string               `json:"domain"`
	Owners   []pendingSignUpOwner `json:"owners"`
}

// GetPendingSignUp handles GET /api/pending-signup: who is signing up and
// which organizations they may join. Public, as they have no account yet.
func (h *Handlers) GetPendingSignUp(w http.ResponseWriter, r *http.Request) {
	p, ok := h.pendingSignUps.peek(pendingSignUpToken(r))
	if !ok {
		h.writeError(w, http.StatusNotFound, errSignUpExpiredMessage)
		return
	}
	organizations := []pendingSignUpOrganization{}
	for _, rule := range p.rules {
		org, err := h.pendingSignUpOrganization(r.Context(), p, rule)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			h.serverError(w, r, err)
			return
		}
		organizations = append(organizations, org)
	}
	if len(organizations) == 0 {
		h.writeError(w, http.StatusGone, "that organization no longer exists, sign in again")
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"email": p.params.Email, "organizations": organizations})
}

func (h *Handlers) pendingSignUpOrganization(ctx context.Context, p pendingSignUp, rule sqlcgen.OrgJoinRule) (pendingSignUpOrganization, error) {
	org, err := h.queries.GetOrganization(ctx, rule.OrganizationID)
	if err != nil {
		return pendingSignUpOrganization{}, err
	}
	res := pendingSignUpOrganization{
		ID:      org.ID,
		Company: rule.CompanyName,
		Domain:  org.Subdomain + "." + h.baseDomain,
		Owners:  []pendingSignUpOwner{},
	}
	users, err := h.queries.ListUsersByOrganization(ctx, org.ID)
	if err != nil {
		return res, err
	}
	for _, u := range users {
		if u.Role == RoleOwner {
			res.Owners = append(res.Owners, pendingSignUpOwner{Name: u.Name, Email: u.Email, EmailVerified: u.EmailVerified != 0})
		}
	}
	directoryUser, ok, err := directoryUserOf(ctx, h.queries.Queries, org.ID, p.params.Provider, p.params.ProviderUserID)
	res.Approved = ok && directoryUser.Active != 0 && p.params.Provider != auth.GitHubProviderName
	return res, err
}

// CompletePendingSignUp handles POST /api/pending-signup. It creates the
// account, either in the matching organization pending approval or in a new
// one, and signs it in.
func (h *Handlers) CompletePendingSignUp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Choice string `json:"choice"`
		// OrganizationID is which one to join.
		OrganizationID string `json:"organizationId"`
	}
	if !h.decodeJSONBody(w, r, &req) {
		return
	}
	if req.Choice != signUpChoiceJoin && req.Choice != signUpChoiceNewOrg {
		h.writeError(w, http.StatusBadRequest, "invalid choice")
		return
	}
	// Taking it keeps a double submit from creating two organizations.
	p, restore, ok := h.pendingSignUps.take(pendingSignUpToken(r))
	if !ok {
		h.writeError(w, http.StatusNotFound, errSignUpExpiredMessage)
		return
	}

	ctx := r.Context()
	rule := p.rule(req.OrganizationID)
	user, err := h.createPendingSignUp(ctx, p, req.Choice, rule)
	if err != nil {
		restore()
		if errors.Is(err, errJoinRuleGone) {
			h.writeError(w, http.StatusGone, "this organization no longer accepts people from "+rule.CompanyName)
			return
		}
		if errors.Is(err, errDirectoryInactive) {
			h.writeError(w, http.StatusForbidden, rule.CompanyName+"'s directory lists your account as inactive, contact your admin")
			return
		}
		h.writeSignUpError(w, r, err)
		return
	}
	setPendingSignUpCookie(w, "", -1)

	if err := h.queries.TouchUserLastLogin(ctx, user.ID); err != nil {
		h.logger.Error("touch user last login", "error", err)
	}
	if err := h.followDirectory(ctx, user.OrganizationID); err != nil {
		h.serverError(w, r, err)
		return
	}
	if err := auth.StoreUserSession(w, r, user.ID); err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusCreated, map[string]bool{"ok": true})
}

// rule returns the rule of the organization with id among those shown.
func (p pendingSignUp) rule(id string) sqlcgen.OrgJoinRule {
	i := slices.IndexFunc(p.rules, func(r sqlcgen.OrgJoinRule) bool { return r.OrganizationID == id })
	if i < 0 {
		return sqlcgen.OrgJoinRule{}
	}
	return p.rules[i]
}

func (h *Handlers) createPendingSignUp(ctx context.Context, p pendingSignUp, choice string, shown sqlcgen.OrgJoinRule) (sqlcgen.User, error) {
	// They may have finished signing up in another tab.
	user, err := h.queries.GetUserByProvider(ctx, sqlcgen.GetUserByProviderParams{
		Provider:       p.params.Provider,
		ProviderUserID: p.params.ProviderUserID,
	})
	if !errors.Is(err, sql.ErrNoRows) {
		return user, err
	}
	if choice == signUpChoiceNewOrg {
		return h.createNewUser(ctx, p.params, "")
	}
	rule, err := h.queries.GetJoinRule(ctx, sqlcgen.GetJoinRuleParams{Provider: shown.Provider, MatchValue: shown.MatchValue})
	if errors.Is(err, sql.ErrNoRows) || (err == nil && rule.OrganizationID != shown.OrganizationID) {
		return sqlcgen.User{}, errJoinRuleGone
	}
	if err != nil {
		return sqlcgen.User{}, err
	}
	if err := h.checkDirectoryAllows(ctx, rule.OrganizationID, p.params); err != nil {
		return sqlcgen.User{}, err
	}
	return h.createJoiningUser(ctx, p.params, rule)
}

// checkDirectoryAllows returns errDirectoryInactive if orgID's directory
// says the person signing up has left.
func (h *Handlers) checkDirectoryAllows(ctx context.Context, orgID string, params sqlcgen.CreateUserParams) error {
	unlock := h.lockDirectory(orgID)
	defer unlock()
	d, ok, err := directoryUserOf(ctx, h.queries.Queries, orgID, params.Provider, params.ProviderUserID)
	if err != nil {
		return err
	}
	if ok && d.Active == 0 {
		return errDirectoryInactive
	}
	if ok || params.Provider != auth.GitHubProviderName {
		return nil
	}
	// The sign-in proved they're a member, and only people who were listed
	// can be found missing later.
	return saveDirectoryPerson(ctx, h.queries.Queries, orgID, directoryPerson{
		id: params.ProviderUserID, name: params.Name, active: true,
	}, false)
}
