package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/adapters/humago"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

// cookieAuth names the security scheme of operations that need a signed-in
// session.
const cookieAuth = "session"

// apiError is answered as {"error": Message} with status, the body every
// console API error has.
type apiError struct {
	status  int
	Message string `json:"error"`
}

func (e *apiError) Error() string  { return e.Message }
func (e *apiError) GetStatus() int { return e.status }

// errorf returns an apiError with status and a formatted message.
func errorf(status int, format string, args ...any) error {
	return &apiError{status: status, Message: fmt.Sprintf(format, args...)}
}

// internalError logs err and returns the generic 500 answer, which doesn't
// leak err to the client.
func (h *Handlers) internalError(ctx context.Context, err error) error {
	h.loggerFromContext(ctx).Error("request failed", "error", err)
	return errorf(http.StatusInternalServerError, "internal server error")
}

// writeError answers r with err, for the handlers outside the API document:
// an *apiError as itself, anything else as internalError does.
func (h *Handlers) writeError(w http.ResponseWriter, r *http.Request, err error) {
	e, ok := errors.AsType[*apiError](err)
	if !ok {
		e, _ = errors.AsType[*apiError](h.internalError(r.Context(), err))
	}
	h.writeJSON(w, e.status, e)
}

// okBody is the answer of an operation that only reports success.
type okBody struct {
	OK bool `json:"ok"`
}

// okOutput is the response of an operation that only reports success.
type okOutput struct{ Body okBody }

var okResult = &okOutput{Body: okBody{OK: true}}

// caller returns the signed-in user and their organization, with ctx
// carrying a logger for that organization.
func (h *Handlers) caller(ctx context.Context) (context.Context, *sqlcgen.User, sqlcgen.Organization, error) {
	user, authed := auth.UserFromContext(ctx)
	if !authed {
		return ctx, nil, sqlcgen.Organization{}, errorf(http.StatusUnauthorized, "unauthenticated")
	}
	org, err := h.queries.GetOrganization(ctx, user.OrganizationID)
	if err != nil {
		return ctx, nil, sqlcgen.Organization{}, h.internalError(ctx, err)
	}
	return h.withOrgLogger(ctx, org.Subdomain), user, org, nil
}

// signedIn returns op as an operation only a signed-in session may call:
// requireAuth answers 401 for any other request.
func signedIn(op huma.Operation, requireAuth func(http.HandlerFunc) http.HandlerFunc) huma.Operation {
	op.Security = []map[string][]string{{cookieAuth: {}}}
	op.Errors = append(op.Errors, http.StatusUnauthorized)
	op.Middlewares = append(op.Middlewares, func(ctx huma.Context, next func(huma.Context)) {
		r, w := humago.Unwrap(ctx)
		requireAuth(func(_ http.ResponseWriter, r *http.Request) {
			next(huma.WithContext(ctx, r.Context()))
		})(w, r)
	})
	return op
}

type rawHTTPKey struct{}

// rawHTTP is the request and response writer of an operation that needs
// them, e.g. to change the session cookie.
type rawHTTP struct {
	w http.ResponseWriter
	r *http.Request
}

// withRawHTTP returns op as an operation whose context carries its request
// and response writer (see rawHTTPFromContext).
func withRawHTTP(op huma.Operation) huma.Operation {
	op.Middlewares = append(op.Middlewares, func(ctx huma.Context, next func(huma.Context)) {
		r, w := humago.Unwrap(ctx)
		next(huma.WithValue(ctx, rawHTTPKey{}, rawHTTP{w: w, r: r}))
	})
	return op
}

// rawHTTPFromContext returns the response writer and request withRawHTTP
// put in ctx.
func rawHTTPFromContext(ctx context.Context) (http.ResponseWriter, *http.Request) {
	raw, _ := ctx.Value(rawHTTPKey{}).(rawHTTP)
	return raw.w, raw.r
}

// withHeadscale returns op as an operation that runs with the caller's
// organization's headscale client in its context (see ensureHeadscale). It
// must wrap an operation signedIn already guards.
func (h *Handlers) withHeadscale(op huma.Operation) huma.Operation {
	op.Errors = append(op.Errors, http.StatusTooManyRequests, http.StatusServiceUnavailable)
	op.Middlewares = append(op.Middlewares, func(ctx huma.Context, next func(huma.Context)) {
		c, err := h.ensureHeadscale(ctx.Context())
		if err != nil {
			r, w := humago.Unwrap(ctx)
			h.writeError(w, r, err)
			return
		}
		next(huma.WithContext(ctx, c))
	})
	return op
}

// registerAPI registers the console API's operations on a.
func (h *Handlers) registerAPI(a huma.API, requireAuth func(http.HandlerFunc) http.HandlerFunc) {
	// authed guards an operation of tag with a signed-in session; hs also
	// gives it the organization's headscale.
	authed := func(tag string, op huma.Operation) huma.Operation {
		op.Tags = []string{tag}
		return signedIn(op, requireAuth)
	}
	hs := func(tag string, op huma.Operation) huma.Operation { return h.withHeadscale(authed(tag, op)) }
	op := func(id, method, path, summary string, errs ...int) huma.Operation {
		return huma.Operation{OperationID: id, Method: method, Path: path, Summary: summary, Errors: errs}
	}
	const get, put, post, del = http.MethodGet, http.MethodPut, http.MethodPost, http.MethodDelete

	huma.Register(a, authed("Session", op("getSession", get, "/api/session",
		"Get the signed-in user and their organization")), h.getSession)
	logout := withRawHTTP(authed("Session", op("logout", post, "/api/logout", "Sign out")))
	logout.DefaultStatus = http.StatusNoContent
	huma.Register(a, logout, h.apiLogout)
	providers := op("getAuthProviders", get, "/api/auth/providers", "List the configured login providers")
	providers.Tags = []string{"Session"}
	huma.Register(a, providers, h.getAuthProviders)
	huma.Register(a, authed("Session", op("listPasskeys", get, "/api/passkeys",
		"List the caller's passkeys")), h.listPasskeys)
	huma.Register(a, authed("Session", op("deletePasskey", del, "/api/passkeys/{id}",
		"Delete one of the caller's passkeys", 404, 409)), h.deletePasskey)

	huma.Register(a, authed("DNS", op("getDNSSettings", get, "/api/dns",
		"Get the organization's DNS and DERP settings")), h.getDNSSettings)
	huma.Register(a, authed("DNS", op("updateDNSSettings", put, "/api/dns",
		"Replace the organization's DNS settings", 400, 403)), h.updateDNSSettings)
	huma.Register(a, authed("DNS", op("updateDERPSettings", put, "/api/dns/derp",
		"Replace the organization's DERP settings", 400, 403)), h.updateDERPSettings)

	huma.Register(a, authed("Policy", op("getAuthRestrictions", get, "/api/auth-restrictions",
		"Get the organization's OIDC login allowlist")), h.getAuthRestrictions)
	huma.Register(a, authed("Policy", op("updateAuthRestrictions", put, "/api/auth-restrictions",
		"Replace the organization's OIDC login allowlist", 400, 403)), h.updateAuthRestrictions)
	huma.Register(a, hs("Policy", op("getAccessControlPolicy", get, "/api/access-control",
		"Get the organization's ACL policy")), h.getAccessControlPolicy)
	huma.Register(a, hs("Policy", op("checkAccessControlPolicy", post, "/api/access-control/check",
		"Validate an ACL policy and run its tests without saving it", 400, 403)), h.checkAccessControlPolicy)
	huma.Register(a, hs("Policy", op("updateAccessControlPolicy", put, "/api/access-control",
		"Replace the organization's ACL policy", 400, 403)), h.updateAccessControlPolicy)
	huma.Register(a, authed("Policy", op("formatHuJSON", post, "/api/hujson/format",
		"Format a HuJSON document", 400)), h.formatHuJSON)

	huma.Register(a, hs("Auth keys", op("listAuthKeys", get, "/api/auth-keys",
		"List the pre-authentication keys the caller may see")), h.listAuthKeys)
	huma.Register(a, hs("Auth keys", op("createAuthKey", post, "/api/auth-keys",
		"Create a pre-authentication key", 400, 403, 404)), h.createAuthKey)
	huma.Register(a, hs("Auth keys", op("revokeAuthKey", del, "/api/auth-keys/{id}",
		"Revoke a pre-authentication key", 403)), h.revokeAuthKey)

	huma.Register(a, hs("Machines", op("listMachines", get, "/api/machines",
		"List the organization's machines")), h.listMachines)
	huma.Register(a, hs("Machines", op("getMachineByIP", get, "/api/machines/by-ip/{ip}",
		"Get the machine with a Tailscale address", 404)), h.getMachineByIP)
	huma.Register(a, hs("Machines", op("registerMachine", post, "/api/machines/register",
		"Register a machine waiting at its registration key", 400, 403, 404)), h.registerMachine)
	huma.Register(a, hs("Machines", op("renameMachine", post, "/api/machines/{id}/rename",
		"Rename a machine", 400, 403, 404)), h.renameMachine)
	huma.Register(a, hs("Machines", op("setMachineTags", post, "/api/machines/{id}/tags",
		"Replace a machine's tags", 400, 403)), h.setMachineTags)
	huma.Register(a, hs("Machines", op("setMachineRoutes", post, "/api/machines/{id}/routes",
		"Replace a machine's approved routes", 403, 404)), h.setMachineRoutes)
	huma.Register(a, hs("Machines", op("expireMachine", post, "/api/machines/{id}/expire",
		"Expire a machine's key, or change its expiry", 400, 403, 404)), h.expireMachine)
	huma.Register(a, hs("Machines", op("deleteMachine", del, "/api/machines/{id}",
		"Delete a machine", 403, 404)), h.deleteMachine)
	huma.Register(a, hs("Machines", op("createSSHSession", post, "/api/machines/{id}/ssh-session",
		"Start a browser SSH session to a machine", 404, 409)), h.createSSHSession)

	huma.Register(a, authed("Members", op("listMembers", get, "/api/members",
		"List the organization's members")), h.listMembers)
	huma.Register(a, authed("Members", op("transferOwnership", post, "/api/members/transfer-ownership",
		"Make another member the owner", 400, 403, 404)), h.transferOwnership)
	huma.Register(a, authed("Members", op("updateMemberRole", post, "/api/members/{id}/role",
		"Change a member's role", 400, 403, 404)), h.updateMemberRole)
	huma.Register(a, hs("Members", op("removeMember", del, "/api/members/{id}",
		"Remove a member, with their machines", 400, 403, 404)), h.removeMember)
	deleteAccount := withRawHTTP(hs("Members", op("deleteAccount", del, "/api/account",
		"Delete the caller's own account", 409)))
	deleteAccount.DefaultStatus = http.StatusNoContent
	huma.Register(a, deleteAccount, h.deleteOwnAccount)

	huma.Register(a, authed("Members", op("listInvites", get, "/api/invites",
		"List the organization's pending invites", 403)), h.listInvites)
	createInvite := authed("Members", op("createInvite", post, "/api/invites",
		"Invite someone to the organization", 400, 403))
	createInvite.DefaultStatus = http.StatusCreated
	huma.Register(a, createInvite, h.createInvite)
	huma.Register(a, authed("Members", op("deleteInvite", del, "/api/invites/{id}",
		"Revoke an invite", 403, 404)), h.deleteInvite)
	invitePreview := op("getInvitePreview", get, "/api/invites/{token}",
		"Preview an invite before signing in", 404)
	invitePreview.Tags = []string{"Members"}
	huma.Register(a, invitePreview, h.getInvitePreview)

	huma.Register(a, hs("Funnel", op("listFunnelRoutes", get, "/api/funnel",
		"List the organization's funnel routes")), h.listFunnelRoutes)
	huma.Register(a, hs("Funnel", op("createFunnelRoute", post, "/api/funnel",
		"Expose a port of a machine publicly", 400, 403, 409, 502)), h.createFunnelRoute)
	huma.Register(a, authed("Funnel", op("deleteFunnelRoute", del, "/api/funnel/{id}",
		"Delete a funnel route", 403, 404)), h.deleteFunnelRoute)
}
