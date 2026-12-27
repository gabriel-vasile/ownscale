package handlers

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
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
	groups []string
	// organizationID is the organization shown to the person, so a rule
	// that changes hands meanwhile can't send them to another one.
	organizationID string
	// companyName is the company that rule accepted.
	companyName string
}

// matchingJoinRule returns the join rule matching params' login, if any.
func (h *Handlers) matchingJoinRule(ctx context.Context, params sqlcgen.CreateUserParams) (rule sqlcgen.OrgJoinRule, ok bool, err error) {
	if params.JoinKey == "" {
		return sqlcgen.OrgJoinRule{}, false, nil
	}
	rule, err = h.queries.GetJoinRule(ctx, sqlcgen.GetJoinRuleParams{
		Provider:   params.Provider,
		MatchValue: params.JoinKey,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return sqlcgen.OrgJoinRule{}, false, nil
	}
	return rule, err == nil, err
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

// GetPendingSignUp handles GET /api/pending-signup: who is signing up and
// which organization they may join. Public, as they have no account yet.
func (h *Handlers) GetPendingSignUp(w http.ResponseWriter, r *http.Request) {
	p, ok := h.pendingSignUps.peek(pendingSignUpToken(r))
	if !ok {
		h.writeError(w, http.StatusNotFound, errSignUpExpiredMessage)
		return
	}
	org, err := h.queries.GetOrganization(r.Context(), p.organizationID)
	if errors.Is(err, sql.ErrNoRows) {
		h.writeError(w, http.StatusGone, "that organization no longer exists, sign in again")
		return
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	users, err := h.queries.ListUsersByOrganization(r.Context(), org.ID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	owners := []pendingSignUpOwner{}
	for _, u := range users {
		if u.Role == RoleOwner {
			owners = append(owners, pendingSignUpOwner{Name: u.Name, Email: u.Email, EmailVerified: u.EmailVerified != 0})
		}
	}
	directoryUser, inDirectory, err := h.directoryUserOf(r.Context(), org.ID, p.params.Provider, p.params.ProviderUserID)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{
		"email":              p.params.Email,
		"company":            p.companyName,
		"approved":           inDirectory && directoryUser.Active != 0,
		"organizationDomain": org.Subdomain + "." + h.baseDomain,
		"owners":             owners,
	})
}

// CompletePendingSignUp handles POST /api/pending-signup. It creates the
// account, either in the matching organization pending approval or in a new
// one, and signs it in.
func (h *Handlers) CompletePendingSignUp(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Choice string `json:"choice"`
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
	user, err := h.createPendingSignUp(ctx, p, req.Choice)
	if err != nil {
		restore()
		if errors.Is(err, errJoinRuleGone) {
			h.writeError(w, http.StatusGone, "this organization no longer accepts people from "+p.companyName)
			return
		}
		if errors.Is(err, errDirectoryInactive) {
			h.writeError(w, http.StatusForbidden, p.companyName+"'s directory lists your account as inactive, contact your admin")
			return
		}
		h.writeSignUpError(w, r, err)
		return
	}
	setPendingSignUpCookie(w, "", -1)

	if err := h.recordOAuthLogin(ctx, user.ID, p.groups); err != nil {
		h.serverError(w, r, err)
		return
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

func (h *Handlers) createPendingSignUp(ctx context.Context, p pendingSignUp, choice string) (sqlcgen.User, error) {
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
	rule, ok, err := h.matchingJoinRule(ctx, p.params)
	if err != nil {
		return sqlcgen.User{}, err
	}
	if !ok || rule.OrganizationID != p.organizationID {
		return sqlcgen.User{}, errJoinRuleGone
	}
	if d, ok, err := h.directoryUserOf(ctx, rule.OrganizationID, p.params.Provider, p.params.ProviderUserID); err != nil {
		return sqlcgen.User{}, err
	} else if ok && d.Active == 0 {
		return sqlcgen.User{}, errDirectoryInactive
	}
	return h.createJoiningUser(ctx, p.params, rule)
}
