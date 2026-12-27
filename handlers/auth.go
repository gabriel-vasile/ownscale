package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/auth/oidcprovider"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
	"github.com/gabriel-vasile/ownscale/orgs"

	"github.com/markbates/goth"
	"github.com/markbates/goth/gothic"
	"github.com/rs/xid"
)

// nextCookieName is a short-lived, single-purpose cookie used to remember
// where to redirect the user after OAuth login completes. It is
// intentionally kept separate from gothic's own session cookie: gothic's
// BeginAuthHandler re-reads/re-saves its session from the original request
// as part of starting the provider auth (see GetAuthURL/StoreInSession in
// goth/gothic), which would silently clobber a "next" value stored in that
// same session by BeginAuth just beforehand, since the incoming request
// object never reflects Set-Cookie headers written earlier in the same
// response.
const nextCookieName = "__Host-ownscale_next"

// nextCookieMaxAge is deliberately short: the cookie only needs to survive
// the redirect to the upstream IdP and back.
const nextCookieMaxAge = 10 * 60 // 10 minutes, in seconds

func isInviteAcceptPath(next string) bool {
	return strings.HasPrefix(next, "/invite/")
}

// inviteTokenFromNext extracts the invite token from a next path of the
// form "/invite/{token}" (see AcceptInvite.tsx's /login?next=... redirect).
func inviteTokenFromNext(next string) (token string, ok bool) {
	if !isInviteAcceptPath(next) {
		return "", false
	}
	token = strings.TrimPrefix(next, "/invite/")
	if token == "" {
		return "", false
	}
	return token, true
}

type inviteInvalidError struct{ msg string }

func (e *inviteInvalidError) Error() string { return e.msg }

// errUsernameTaken means a passkey sign-up chose a username already used by
// another passkey account in the same organization.
var errUsernameTaken = errors.New("username is already taken in this organization")

var errHeadscaleUnavailable = errors.New("headscale is unavailable")

// errMaxOrgsMessage is shown to someone signing in without an invite once
// OWNSCALE_MAX_ORGS organizations exist.
const errMaxOrgsMessage = "this server isn't accepting new organizations, ask an organization's admin for an invite"

// subdomainHint returns the subdomain u asks for: their email's local part.
// Passkey usernames are self-chosen, so they don't get one.
func subdomainHint(u sqlcgen.CreateUserParams) string {
	if u.Provider == passkeyProvider || u.EmailVerified == 0 {
		return ""
	}
	local, _, _ := strings.Cut(u.Email, "@")
	return local
}

// createNewUser creates a brand-new user row, always with a resolved
// organization and role: the invite's organization+role (when next points
// at an invite-accept path, consuming the invite atomically with user
// creation), else a freshly created organization with the owner role.
func (h *Handlers) createNewUser(ctx context.Context, params sqlcgen.CreateUserParams, next string) (_ sqlcgen.User, err error) {
	defer derrors.Wrap(&err, "h.createNewUser(%q)", next)

	token, isInvite := inviteTokenFromNext(next)
	if !isInvite {
		subdomain, err := h.orgs.NextSubdomain(ctx, subdomainHint(params))
		if err != nil {
			return sqlcgen.User{}, err
		}
		org, err := h.orgs.Create(ctx, subdomain)
		if err != nil {
			return sqlcgen.User{}, err
		}
		params.OrganizationID = org.ID
		params.Role = RoleOwner
		return h.insertUser(ctx, org.Subdomain, params, func(q *sqlcgen.Queries, params sqlcgen.CreateUserParams) (sqlcgen.User, error) {
			return q.CreateUser(ctx, params)
		})
	}

	inv, err := h.queries.GetInviteByToken(ctx, token)
	if errors.Is(err, sql.ErrNoRows) {
		return sqlcgen.User{}, &inviteInvalidError{"invite not found"}
	}
	if err != nil {
		return sqlcgen.User{}, err
	}
	if inv.AcceptedAt.Valid {
		return sqlcgen.User{}, &inviteInvalidError{"invite has already been used"}
	}
	if inv.ExpiresAt.Before(time.Now()) {
		return sqlcgen.User{}, &inviteInvalidError{"invite has expired"}
	}
	params.OrganizationID = inv.OrganizationID
	params.Role = inv.Role

	org, err := h.queries.GetOrganization(ctx, inv.OrganizationID)
	if err != nil {
		return sqlcgen.User{}, err
	}
	return h.insertUser(ctx, org.Subdomain, params, func(q *sqlcgen.Queries, params sqlcgen.CreateUserParams) (sqlcgen.User, error) {
		if err := h.checkPasskeyUsername(ctx, q, params); err != nil {
			return sqlcgen.User{}, err
		}
		// The user row must exist before accepted_by_user_id can
		// reference it, so create the user first.
		user, err := q.CreateUser(ctx, params)
		if err != nil {
			return sqlcgen.User{}, err
		}
		n, err := q.MarkInviteAcceptedIfPending(ctx, sqlcgen.MarkInviteAcceptedIfPendingParams{
			AcceptedByUserID: sql.NullString{String: params.ID, Valid: true},
			ID:               inv.ID,
		})
		if err != nil {
			return sqlcgen.User{}, err
		}
		if n == 0 {
			return sqlcgen.User{}, &inviteInvalidError{"invite has already been used"}
		}
		return user, nil
	})
}

// createJoiningUser creates a user in rule's organization, pending the
// approval of a manager or of the company directory.
func (h *Handlers) createJoiningUser(ctx context.Context, params sqlcgen.CreateUserParams, rule sqlcgen.OrgJoinRule) (sqlcgen.User, error) {
	org, err := h.queries.GetOrganization(ctx, rule.OrganizationID)
	if err != nil {
		return sqlcgen.User{}, err
	}
	params.OrganizationID = org.ID
	params.Role = rule.Role
	params.PendingApproval = 1
	return h.insertUser(ctx, org.Subdomain, params, func(q *sqlcgen.Queries, params sqlcgen.CreateUserParams) (sqlcgen.User, error) {
		return q.CreateUser(ctx, params)
	})
}

// insertUser creates the headscale user of the user
// params describes in subdomain's organization, then runs insert in a
// transaction with params.HeadscaleUserID set. The headscale user is
// deleted again if insert fails.
func (h *Handlers) insertUser(
	ctx context.Context,
	subdomain string,
	params sqlcgen.CreateUserParams,
	insert func(q *sqlcgen.Queries, params sqlcgen.CreateUserParams) (sqlcgen.User, error),
) (sqlcgen.User, error) {
	client, err := h.hs.Ensure(ctx, subdomain)
	if err != nil {
		return sqlcgen.User{}, fmt.Errorf("%w: %w", errHeadscaleUnavailable, err)
	}
	hsID, err := h.createHeadscaleUser(ctx, subdomain, client, params)
	if err != nil {
		return sqlcgen.User{}, fmt.Errorf("%w: %w", errHeadscaleUnavailable, err)
	}
	params.HeadscaleUserID = hsID

	user, err := func() (sqlcgen.User, error) {
		q, commit, rollback, err := h.queries.StartTx(ctx)
		if err != nil {
			return sqlcgen.User{}, err
		}
		defer rollback()
		user, err := insert(q, params)
		if err != nil {
			return sqlcgen.User{}, err
		}
		return user, commit()
	}()
	if err != nil {
		h.deleteHeadscaleUser(ctx, client, hsID)
		return sqlcgen.User{}, err
	}
	return user, nil
}

// checkPasskeyUsername returns errUsernameTaken if params is a passkey
// sign-up whose username is already used in its organization.
func (h *Handlers) checkPasskeyUsername(ctx context.Context, q *sqlcgen.Queries, params sqlcgen.CreateUserParams) error {
	if params.Provider != passkeyProvider {
		return nil
	}
	taken, err := q.CountOrgProviderEmail(ctx, sqlcgen.CountOrgProviderEmailParams{
		OrganizationID: params.OrganizationID,
		Provider:       passkeyProvider,
		Email:          params.Email,
	})
	if err != nil {
		return err
	}
	if taken > 0 {
		return errUsernameTaken
	}
	return nil
}

// writeSignUpError responds to a failure to create a user.
func (h *Handlers) writeSignUpError(w http.ResponseWriter, r *http.Request, err error) {
	if invErr, ok := errors.AsType[*inviteInvalidError](err); ok {
		h.writeError(w, http.StatusGone, invErr.Error())
		return
	}
	switch {
	case errors.Is(err, orgs.ErrMaxOrgs):
		h.writeError(w, http.StatusForbidden, errMaxOrgsMessage)
	case errors.Is(err, orgs.ErrClientLimit):
		h.writeError(w, http.StatusTooManyRequests, err.Error())
	case errors.Is(err, errHeadscaleUnavailable), errors.Is(err, orgs.ErrNotRunning):
		h.logger.Warn("sign-up: create headscale user", "error", err)
		h.writeError(w, http.StatusServiceUnavailable, "headscale is unavailable right now, try again in a moment")
	case errors.Is(err, errUsernameTaken):
		h.writeError(w, http.StatusConflict, "that username is already taken in this organization")
	default:
		h.serverError(w, r, err)
	}
}

// AuthProviders reports which upstream login providers are configured, so
// the login page can render each button accordingly (greyed out with an
// explanatory tooltip when disabled, rather than a dead link). Public:
// served before login.
func (h *Handlers) AuthProviders(w http.ResponseWriter, r *http.Request) {
	h.writeJSON(w, http.StatusOK, map[string]bool{
		"oidc":      h.authProviders.OIDC,
		"google":    h.authProviders.Google,
		"microsoft": h.authProviders.Microsoft,
		"github":    h.authProviders.GitHub,
		"passkey":   h.authProviders.Passkey,
	})
}

// BeginAuth kicks off the OAuth flow for the {provider} path segment.
func (h *Handlers) BeginAuth(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	// Always overwrite: an abandoned earlier sign-in may have left a next
	// (e.g. an invite) that must not apply to this one.
	maxAge := nextCookieMaxAge
	if next == "" {
		maxAge = -1
	}
	http.SetCookie(w, &http.Cookie{
		Name:     nextCookieName,
		Value:    next,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	})
	gothic.BeginAuthHandler(w, r)
}

// boolToInt64 converts a bool to SQLite's 0/1 integer representation, used
// for the users.email_verified column (sqlc models it as int64 since
// SQLite has no native boolean type).
func boolToInt64(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// This only works for google, not microsoft.
func emailVerifiedFromGothUser(gothUser goth.User) bool {
	for _, key := range []string{"verified_email", "email_verified"} {
		if v, ok := gothUser.RawData[key].(bool); ok {
			return v
		}
	}
	return false
}

// groupsFromGothUser returns the "groups" claim of an OIDC login, which
// providers send either as a list or as a single string. Other providers
// have no such claim and get no groups.
func groupsFromGothUser(gothUser goth.User) []string {
	groups := []string{}
	switch v := gothUser.RawData["groups"].(type) {
	case string:
		groups = append(groups, v)
	case []any:
		for _, g := range v {
			if s, ok := g.(string); ok {
				groups = append(groups, s)
			}
		}
	}
	return groups
}

func (h *Handlers) AuthCallback(w http.ResponseWriter, r *http.Request) {
	gothUser, err := gothic.CompleteUserAuth(w, r)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	// GitHub accounts may have no display name, only a login.
	if gothUser.Name == "" {
		gothUser.Name = gothUser.NickName
	}

	var next string
	if c, err := r.Cookie(nextCookieName); err == nil {
		next = c.Value
	}
	http.SetCookie(w, &http.Cookie{
		Name:     nextCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteNoneMode,
	})

	ctx := r.Context()
	emailVerified := emailVerifiedFromGothUser(gothUser)
	company := companyOf(gothUser)
	user, err := h.queries.GetUserByProvider(ctx, sqlcgen.GetUserByProviderParams{
		Provider:       gothUser.Provider,
		ProviderUserID: gothUser.UserID,
	})
	switch {
	case errors.Is(err, sql.ErrNoRows):
		params := sqlcgen.CreateUserParams{
			ID:             xid.New().String(),
			Provider:       gothUser.Provider,
			ProviderUserID: gothUser.UserID,
			Email:          gothUser.Email,
			Name:           gothUser.Name,
			AvatarUrl:      gothUser.AvatarURL,
			EmailVerified:  boolToInt64(emailVerified),
			JoinKey:        company.key,
			CompanyName:    company.name,
		}
		if _, isInvite := inviteTokenFromNext(next); !isInvite {
			rule, ok, err := h.matchingJoinRule(ctx, params)
			if err != nil {
				h.serverError(w, r, err)
				return
			}
			if ok {
				h.askToJoin(w, r, pendingSignUp{
					params:         params,
					groups:         groupsFromGothUser(gothUser),
					organizationID: rule.OrganizationID,
					companyName:    rule.CompanyName,
				})
				return
			}
		}
		user, err = h.createNewUser(ctx, params, next)
		if err != nil {
			h.writeSignUpError(w, r, err)
			return
		}
	case err != nil:
		h.serverError(w, r, err)
		return
	default:
		// Existing user: keep profile fields fresh.
		if updErr := h.queries.UpdateUserProfile(ctx, sqlcgen.UpdateUserProfileParams{
			Email:         gothUser.Email,
			Name:          gothUser.Name,
			AvatarUrl:     gothUser.AvatarURL,
			EmailVerified: boolToInt64(emailVerified),
			JoinKey:       company.key,
			CompanyName:   company.name,
			ID:            user.ID,
		}); updErr != nil {
			h.logger.Error("update user profile", "error", updErr)
		}
	}

	// Failing the login keeps a user removed from a group from passing
	// headscale's allowed_groups check with stale groups.
	if err := h.recordOAuthLogin(ctx, user.ID, groupsFromGothUser(gothUser)); err != nil {
		h.serverError(w, r, err)
		return
	}

	// Someone who joined by invitation may already be in the directory.
	if err := h.followDirectory(ctx, user.OrganizationID); err != nil {
		h.serverError(w, r, err)
		return
	}

	h.finishLogin(w, r, user, next)
}

// recordOAuthLogin saves the groups userID's login reported and when it
// happened.
func (h *Handlers) recordOAuthLogin(ctx context.Context, userID string, groups []string) error {
	groupsJSON, err := json.Marshal(groups)
	if err != nil {
		return err
	}
	if err := h.queries.UpdateUserUpstreamGroups(ctx, sqlcgen.UpdateUserUpstreamGroupsParams{
		UpstreamGroups: string(groupsJSON),
		ID:             userID,
	}); err != nil {
		return err
	}
	if err := h.queries.TouchUserLastLogin(ctx, userID); err != nil {
		h.logger.Error("touch user last login", "error", err)
	}
	return nil
}

// isSafeNext reports whether next is a same-origin path that is safe to
// redirect to. Browsers read a backslash as a slash, so `/\host` and `//host`
// both point at another host. Backslashes and control characters are rejected.
func isSafeNext(next string) bool {
	if !strings.HasPrefix(next, "/") || (len(next) > 1 && (next[1] == '/' || next[1] == '\\')) {
		return false
	}
	for _, c := range next {
		if c == '\\' || c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// finishLogin completes a login/registration for user, regardless of which
// auth method produced it: OAuth callback, passkey registration, or passkey login.
func (h *Handlers) finishLogin(w http.ResponseWriter, r *http.Request, user sqlcgen.User, next string) {
	if err := auth.StoreUserSession(w, r, user.ID); err != nil {
		h.serverError(w, r, err)
		return
	}
	if nextID := oidcprovider.AuthRequestIDFromNext(next); nextID != "" && h.oidc != nil {
		if err := h.oidc.AuthorizeAuthRequest(r.Context(), nextID, user.ID); errors.Is(err, oidcprovider.ErrNotMember) {
			http.Error(w, "You aren't a member of this organization. Ask its owner for an invite.", http.StatusForbidden)
			return
		} else if errors.Is(err, oidcprovider.ErrSuspended) {
			http.Error(w, "Your account is suspended. Contact an admin of this organization.", http.StatusForbidden)
			return
		} else if errors.Is(err, oidcprovider.ErrPendingApproval) {
			http.Error(w, "Your account is waiting for an admin of this organization to approve it.", http.StatusForbidden)
			return
		} else if err != nil {
			h.serverError(w, r, err)
			return
		}
	}
	if isSafeNext(next) {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// Logout clears the session and returns to the login page. Kept as a plain
// GET redirect for non-JS fallback links.
func (h *Handlers) Logout(w http.ResponseWriter, r *http.Request) {
	if err := auth.ClearUserSession(w, r); err != nil {
		h.serverError(w, r, err)
		return
	}
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// APILogout clears the session and returns 204 No Content, for use by the
// SPA (which then redirects client-side to /login).
func (h *Handlers) APILogout(w http.ResponseWriter, r *http.Request) {
	if err := auth.ClearUserSession(w, r); err != nil {
		h.serverError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
