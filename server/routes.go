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
	"github.com/gabriel-vasile/ownscale/utils"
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
// organizations' and funnels' are compressed and, outside development, get HSTS.
// With h.NoIndex, responses other than funnels' ask search engines not to
// index them.
func NewMux(h *handlers.Handlers, requireAuthAPI func(http.HandlerFunc) http.HandlerFunc, logger *slog.Logger, static http.Handler, oidcHandler http.Handler) http.Handler {
	mux := http.NewServeMux()
	// The console's JSON API, described by api/openapi.yaml.
	h.NewAPI(mux, requireAuthAPI, utils.Version)

	// WebAuthn ceremonies, which end like the OAuth flow below: in a session
	// cookie and a redirect.
	mux.HandleFunc("POST /api/passkey/register/begin", h.PasskeyRegisterBegin)
	mux.HandleFunc("POST /api/passkey/register/finish", h.PasskeyRegisterFinish)
	mux.HandleFunc("POST /api/passkey/login/begin", h.PasskeyLoginBegin)
	mux.HandleFunc("POST /api/passkey/login/finish", h.PasskeyLoginFinish)
	mux.HandleFunc("POST /api/passkeys/register/begin", requireAuthAPI(h.PasskeyAddBegin))
	mux.HandleFunc("POST /api/passkeys/register/finish", requireAuthAPI(h.PasskeyAddFinish))

	mux.HandleFunc("GET "+orgs.BuiltinDERPMapPath, h.ServeBuiltinDERPMap) // public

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
	baseDomain, contentDomain := h.Domains()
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
		// Funnels pass the target's own responses through untouched.
		if route.kind != hostFunnel {
			next = compressMiddleware(next)
			if hsts {
				next = hstsMiddleware(next)
			}
		}
		loggingMiddleware(logger, route.kind, securityHeadersMiddleware(next)).ServeHTTP(w, r)
	})
}
