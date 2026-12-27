// Package server wires together the HTTP route table: the JSON /api/*
// surface, the browser-driven OAuth redirect routes, and the SPA catch-all.
// It is factored out of main() so integration tests can build the exact
// same mux without spawning the real process.
package server

import (
	"log/slog"
	"net/http"
	"strings"

	"github.com/gabriel-vasile/ownscale/handlers"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// maxConsoleBodyBytes limits request bodies to the console API and OIDC endpoints.
const maxConsoleBodyBytes = 1 << 20

// NewMux builds ownscale's HTTP handler. It routes by Host (see classifyHost)
// to an organization's headscale, a funnel, the docs site, the content
// domain's landing page or the console's routes below. requireAuthAPI wraps an
// http.HandlerFunc so it only runs for an authenticated session (see
// auth.RequireAuthAPI), responding 401 JSON otherwise. static serves the
// built frontend (SPA fallback to index.html for client-side routes); pass
// http.NotFoundHandler() if the frontend hasn't been built. Every request
// except an organization's is logged via logger. Responses other than
// organizations' and funnels' are compressed, get the console's security
// headers and, outside development, get HSTS.
// With h.NoIndex, responses other than funnels' ask search engines not to
// index them.
func NewMux(h *handlers.Handlers, requireAuthAPI func(http.HandlerFunc) http.HandlerFunc, logger *slog.Logger, static http.Handler, oidcHandler http.Handler) http.Handler {
	mux := http.NewServeMux()

	// Suspended users and those pending approval only get what the console
	// needs to tell them so and let them leave.
	anyUser := requireAuthAPI
	requireAuthAPI = func(next http.HandlerFunc) http.HandlerFunc {
		return anyUser(h.RequireActive(next))
	}

	mux.HandleFunc("GET /api/session", anyUser(h.Session))
	baseDomain, contentDomain := h.Domains()
	mux.HandleFunc("GET /api/docs-context", docsCORS(baseDomain, requireAuthAPI(h.DocsContext)))
	mux.HandleFunc("POST /api/logout", anyUser(h.APILogout))

	mux.HandleFunc("GET /api/machines", requireAuthAPI(h.RequireHeadscaleClient(h.ListMachines)))
	mux.HandleFunc("GET /api/machines/by-ip/{ip}", requireAuthAPI(h.RequireHeadscaleClient(h.GetMachineByIP)))
	mux.HandleFunc("POST /api/machines/register", requireAuthAPI(h.RequireHeadscaleClient(h.RegisterMachine)))
	mux.HandleFunc("POST /api/machines/{id}/rename", requireAuthAPI(h.RequireHeadscaleClient(h.RenameMachine)))
	mux.HandleFunc("POST /api/machines/{id}/tags", requireAuthAPI(h.RequireHeadscaleClient(h.SetMachineTags)))
	mux.HandleFunc("POST /api/machines/{id}/routes", requireAuthAPI(h.RequireHeadscaleClient(h.SetMachineRoutes)))
	mux.HandleFunc("POST /api/machines/{id}/expire", requireAuthAPI(h.RequireHeadscaleClient(h.ExpireMachine)))
	mux.HandleFunc("DELETE /api/machines/{id}", requireAuthAPI(h.RequireHeadscaleClient(h.DeleteMachine)))
	mux.HandleFunc("POST /api/machines/{id}/ssh-session", requireAuthAPI(h.RequireHeadscaleClient(h.CreateSSHSession)))

	mux.HandleFunc("GET /api/auth-keys", requireAuthAPI(h.RequireHeadscaleClient(h.ListAuthKeys)))
	mux.HandleFunc("POST /api/auth-keys", requireAuthAPI(h.RequireHeadscaleClient(h.CreateAuthKey)))
	mux.HandleFunc("DELETE /api/auth-keys/{id}", requireAuthAPI(h.RequireHeadscaleClient(h.RevokeAuthKey)))

	mux.HandleFunc("GET /api/login-server", requireAuthAPI(h.RequireHeadscaleClient(h.GetLoginServer)))
	mux.HandleFunc("PUT /api/login-server", requireAuthAPI(h.UpdateLoginServer))

	mux.HandleFunc("GET /api/members", requireAuthAPI(h.ListMembers))
	mux.HandleFunc("POST /api/members/transfer-ownership", requireAuthAPI(h.TransferOwnership))
	mux.HandleFunc("POST /api/members/{id}/role", requireAuthAPI(h.UpdateMemberRole))
	mux.HandleFunc("POST /api/members/{id}/approve", requireAuthAPI(h.ApproveMember))
	mux.HandleFunc("POST /api/members/{id}/suspend", requireAuthAPI(h.SuspendMember))
	mux.HandleFunc("POST /api/members/{id}/restore", requireAuthAPI(h.RestoreMember))
	mux.HandleFunc("DELETE /api/members/{id}", requireAuthAPI(h.RequireHeadscaleClient(h.RemoveMember)))
	mux.HandleFunc("DELETE /api/account", anyUser(h.RequireHeadscaleClient(h.DeleteAccount)))

	mux.HandleFunc("GET /api/invites", requireAuthAPI(h.ListInvites))
	mux.HandleFunc("POST /api/invites", requireAuthAPI(h.CreateInvite))
	mux.HandleFunc("DELETE /api/invites/{id}", requireAuthAPI(h.DeleteInvite))
	mux.HandleFunc("GET /api/invites/{token}", h.GetInvitePreview) // public: preview before login

	mux.HandleFunc("GET /api/join-rules", requireAuthAPI(h.ListJoinRules))
	mux.HandleFunc("POST /api/join-rules", requireAuthAPI(h.CreateJoinRule))
	mux.HandleFunc("DELETE /api/join-rules/{provider}/{key}", requireAuthAPI(h.DeleteJoinRule))

	mux.HandleFunc("GET /api/directory", requireAuthAPI(h.GetDirectory))
	mux.HandleFunc("POST /api/directory/token", requireAuthAPI(h.CreateDirectoryToken))
	mux.HandleFunc("DELETE /api/directory", requireAuthAPI(h.DeleteDirectory))
	mux.HandleFunc("POST /api/directory/sync", requireAuthAPI(h.SyncDirectory))
	mux.HandleFunc("GET /api/directory/google/connect", requireAuthAPI(h.ConnectGoogleDirectory))
	mux.HandleFunc("GET "+handlers.GoogleDirectoryCallbackPath, requireAuthAPI(h.GoogleDirectoryCallback))
	mux.HandleFunc("GET /api/directory/github/connect", requireAuthAPI(h.ConnectGitHub))
	mux.HandleFunc("GET /api/directory/github/installed", requireAuthAPI(h.GitHubInstalled))
	mux.HandleFunc("GET "+handlers.GitHubDirectoryCallbackPath, requireAuthAPI(h.GitHubDirectoryCallback))
	mux.HandleFunc("POST /api/directory/github/webhook", h.GitHubWebhook) // public: checks GitHub's signature
	// Called by the company directory, with its token.
	mux.Handle(handlers.SCIMPath+"/", h.SCIMHandler())

	// Public: the person signing up has no account until they choose.
	mux.HandleFunc("GET /api/pending-signup", h.GetPendingSignUp)
	mux.HandleFunc("POST /api/pending-signup", h.CompletePendingSignUp)

	mux.HandleFunc("GET /api/auth/providers", h.AuthProviders) // public: which login buttons to show

	mux.HandleFunc("POST /api/passkey/register/begin", h.PasskeyRegisterBegin)
	mux.HandleFunc("POST /api/passkey/register/finish", h.PasskeyRegisterFinish)
	mux.HandleFunc("POST /api/passkey/login/begin", h.PasskeyLoginBegin)
	mux.HandleFunc("POST /api/passkey/login/finish", h.PasskeyLoginFinish)

	mux.HandleFunc("GET /api/passkeys", requireAuthAPI(h.ListPasskeys))
	mux.HandleFunc("POST /api/passkeys/register/begin", requireAuthAPI(h.PasskeyAddBegin))
	mux.HandleFunc("POST /api/passkeys/register/finish", requireAuthAPI(h.PasskeyAddFinish))
	mux.HandleFunc("DELETE /api/passkeys/{id}", requireAuthAPI(h.DeletePasskey))

	mux.HandleFunc("GET /api/access-control", requireAuthAPI(h.RequireHeadscaleClient(h.GetAccessControlPolicy)))
	mux.HandleFunc("POST /api/access-control/check", requireAuthAPI(h.RequireHeadscaleClient(h.CheckAccessControlPolicy)))
	mux.HandleFunc("PUT /api/access-control", requireAuthAPI(h.RequireHeadscaleClient(h.UpdateAccessControlPolicy)))
	mux.HandleFunc("POST /api/hujson/format", requireAuthAPI(h.FormatHuJSON))

	mux.HandleFunc("GET /api/auth-restrictions", requireAuthAPI(h.GetAuthRestrictions))
	mux.HandleFunc("PUT /api/auth-restrictions", requireAuthAPI(h.UpdateAuthRestrictions))

	mux.HandleFunc("GET /api/dns", requireAuthAPI(h.GetDNSSettings))
	mux.HandleFunc("PUT /api/dns", requireAuthAPI(h.UpdateDNSSettings))
	mux.HandleFunc("PUT /api/dns/derp", requireAuthAPI(h.UpdateDERPSettings))
	mux.HandleFunc("GET "+orgs.BuiltinDERPMapPath, h.ServeBuiltinDERPMap) // public

	mux.HandleFunc("GET /api/funnel", requireAuthAPI(h.RequireHeadscaleClient(h.ListFunnelRoutes)))
	mux.HandleFunc("POST /api/funnel", requireAuthAPI(h.RequireHeadscaleClient(h.CreateFunnelRoute)))
	mux.HandleFunc("DELETE /api/funnel/{id}", requireAuthAPI(h.DeleteFunnelRoute))

	// Browser-driven OAuth flow: real redirects, not JSON.
	mux.HandleFunc("GET /auth/{provider}/callback", h.AuthCallback)
	mux.HandleFunc("GET /auth/{provider}", h.BeginAuth)
	mux.HandleFunc("GET /logout", h.Logout)

	if oidcHandler != nil {
		for _, path := range []string{
			"/.well-known/openid-configuration",
			"/authorize",
			"/authorize/callback",
			"/oauth/token",
			"/oauth/introspect",
			"/userinfo",
			"/revoke",
			"/end_session",
			"/keys",
			"/device_authorization",
			"/healthz",
			"/ready",
		} {
			mux.Handle(path, oidcHandler)
		}
	}

	// SPA: serves static assets and falls back to index.html for
	// client-side routes (/, /login, /machines, ...).
	mux.Handle("/", static)

	// Org subdomains, dex and funnels are same-site with the console, so
	// SameSite cookies alone don't stop CSRF.
	console := http.NewCrossOriginProtection().Handler(mux)
	orgHeadscale := newOrgProxy(baseDomain, h.DialOrg, logger)
	hsts := !h.Development()
	noIndex := h.NoIndex()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// RemoteAddr is the real client by now, see TrustedProxies.
		r = r.WithContext(orgs.WithClient(r.Context(), r.RemoteAddr))
		var next http.Handler
		route := classifyHost(r.Host, baseDomain, contentDomain)
		// Funnels serve users' own content; indexing is their call.
		if noIndex && route.kind != hostFunnel {
			w.Header().Set("X-Robots-Tag", "noindex")
		}
		switch route.kind {
		case hostOrg:
			// Checked per request, as pooled connections to an awake org
			// don't dial again.
			if err := h.AllowClient(r.Context(), route.subdomain); err != nil {
				http.Error(w, err.Error(), http.StatusTooManyRequests)
				countResponse(hostOrg.String(), http.StatusTooManyRequests)
				return
			}
			// Headscale's own responses; orgProxy logs at debug level.
			orgHeadscale.serve(w, r, route.subdomain)
			return
		case hostFunnel:
			next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				h.ServeFunnel(w, r, route.label, route.subdomain)
			})
		case hostDocs:
			next = http.HandlerFunc(h.ServeDocs)
		case hostLanding:
			next = http.HandlerFunc(h.ServeLanding)
		case hostWWW:
			next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				host, _ := strings.CutPrefix(strings.ToLower(r.Host), "www.")
				http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
			})
		case hostNotFound:
			next = http.HandlerFunc(http.NotFound)
		default:
			next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Body != nil {
					r.Body = http.MaxBytesReader(w, r.Body, maxConsoleBodyBytes)
				}
				console.ServeHTTP(w, r)
			})
		}
		// Funnels pass the target's own responses through untouched: the
		// console's CSP would break any page with inline styles or scripts.
		if route.kind != hostFunnel {
			next = securityHeadersMiddleware(compressMiddleware(next))
			if hsts {
				next = hstsMiddleware(next)
			}
		}
		loggingMiddleware(logger, route.kind, next).ServeHTTP(w, r)
	})
}
