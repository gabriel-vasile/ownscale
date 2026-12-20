package server

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/handlers"
	"github.com/gabriel-vasile/ownscale/orgs"
)

func newTestMux(t *testing.T) http.Handler {
	t.Helper()
	_, queries := dbtest.New(t)
	h, err := handlers.New(queries, &config.Config{}, nil, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatalf("handlers.New: %v", err)
	}
	requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
		return auth.RequireAuthAPI(queries.Queries, next)
	}
	return NewMux(h, requireAuthAPI, slog.New(slog.DiscardHandler), http.NotFoundHandler(), nil)
}

func TestNewMuxProtectedRoutesRequireAuth(t *testing.T) {
	mux := newTestMux(t)

	protected := []struct {
		method, path string
	}{
		{http.MethodGet, "/api/session"},
		{http.MethodPost, "/api/logout"},
		{http.MethodPut, "/api/dns/derp"},
	}
	for _, p := range protected {
		req := httptest.NewRequest(p.method, p.path, nil)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: status = %d, want %d", p.method, p.path, rec.Code, http.StatusUnauthorized)
		}
	}
}

func TestNewMuxServesBuiltinDERPMapWithoutAuth(t *testing.T) {
	mux := newTestMux(t)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, orgs.BuiltinDERPMapPath, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusOK)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("Content-Type = %q, want JSON", ct)
	}
	if !strings.Contains(rec.Body.String(), "derp1eu.ownscale.net") {
		t.Errorf("body = %s, want the built-in DERP map", rec.Body.String())
	}
}

func TestNewMuxUnmatchedPathFallsBackToStatic(t *testing.T) {
	_, queries := dbtest.New(t)
	h, err := handlers.New(queries, &config.Config{}, nil, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatalf("handlers.New: %v", err)
	}
	requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
		return auth.RequireAuthAPI(queries.Queries, next)
	}

	staticCalled := false
	static := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		staticCalled = true
		w.WriteHeader(http.StatusTeapot)
	})
	mux := NewMux(h, requireAuthAPI, slog.New(slog.DiscardHandler), static, nil)

	req := httptest.NewRequest(http.MethodGet, "/some/spa/route", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if !staticCalled {
		t.Fatal("expected the unmatched path to fall through to the static handler")
	}
	if rec.Code != http.StatusTeapot {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusTeapot)
	}
}

func TestNewMuxSiteHosts(t *testing.T) {
	tests := []struct {
		name          string
		contentDomain string
		host          string
		want          string
	}{
		{"base domain", "example-content.net", "example.com", "docs"},
		{"base domain with port", "example-content.net", "Example.com:443", "docs"},
		{"content domain", "example-content.net", "example-content.net", "landing"},
		{"content domain is base domain", "example.com", "example.com", "docs"},
		{"console", "example-content.net", "console.example.com", "static"},
		{"www on base domain", "example-content.net", "www.example.com", "redirect https://example.com/"},
		{"www on content domain", "example-content.net", "www.example-content.net", "redirect https://example-content.net/"},
		{"unknown name on content domain", "example-content.net", "login.example-content.net", "not found"},
		{"nested name on base domain", "example-content.net", "a.b.example.com", "not found"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, queries := dbtest.New(t)
			h, err := handlers.New(queries, &config.Config{
				BaseDomain:    "example.com",
				ContentDomain: tt.contentDomain,
				DataDir:       t.TempDir(),
			}, nil, slog.New(slog.DiscardHandler), nil)
			if err != nil {
				t.Fatalf("handlers.New: %v", err)
			}
			static := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTeapot)
			})
			requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
				return auth.RequireAuthAPI(queries.Queries, next)
			}
			mux := NewMux(h, requireAuthAPI, slog.New(slog.DiscardHandler), static, nil)

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = tt.host
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			// The docs handler sets its own CSP even when it answers 404,
			// which it does for every page until `make docs` fills
			// docsite/dist (it isn't built in CI's Go tests).
			isDocs := strings.Contains(rec.Header().Get("Content-Security-Policy"), "script-src 'self' 'unsafe-inline'")
			var got string
			switch {
			case rec.Code == http.StatusMovedPermanently:
				got = "redirect " + rec.Header().Get("Location")
			case rec.Code == http.StatusTeapot:
				got = "static"
			case isDocs:
				got = "docs"
			case rec.Code == http.StatusNotFound:
				got = "not found"
			case strings.Contains(rec.Body.String(), "is used by"):
				got = "landing"
			default:
				got = rec.Header().Get("Content-Type")
			}
			if got != tt.want {
				t.Errorf("GET %s/ served %s (status %d), want %s", tt.host, got, rec.Code, tt.want)
			}
		})
	}
}

func TestNewMuxNoIndex(t *testing.T) {
	tests := []struct {
		name    string
		host    string
		noIndex bool
		want    string
	}{
		{"console", "console.example.com", true, "noindex"},
		{"docs", "example.com", true, "noindex"},
		{"landing", "example-content.net", true, "noindex"},
		{"org", "acme.example.com", true, "noindex"},
		{"funnel", "web-acme.example-content.net", true, ""},
		{"console disabled", "console.example.com", false, ""},
		{"docs disabled", "example.com", false, ""},
		{"landing disabled", "example-content.net", false, ""},
		{"org disabled", "acme.example.com", false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, queries := dbtest.New(t)
			h, err := handlers.New(queries, &config.Config{
				BaseDomain:    "example.com",
				ContentDomain: "example-content.net",
				DataDir:       t.TempDir(),
				NoIndex:       tt.noIndex,
			}, nil, slog.New(slog.DiscardHandler), nil)
			if err != nil {
				t.Fatalf("handlers.New: %v", err)
			}
			requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
				return auth.RequireAuthAPI(queries.Queries, next)
			}
			mux := NewMux(h, requireAuthAPI, slog.New(slog.DiscardHandler), http.NotFoundHandler(), nil)

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = tt.host
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if got := rec.Header().Get("X-Robots-Tag"); got != tt.want {
				t.Errorf("GET %s/: X-Robots-Tag = %q, want %q", tt.host, got, tt.want)
			}
		})
	}
}

func TestNewMuxFunnelSkipsConsoleHeaders(t *testing.T) {
	tests := []struct {
		name      string
		host      string
		wantFrame string
	}{
		{"console", "console.example.com", "DENY"},
		{"funnel", "web-acme.example-content.net", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, queries := dbtest.New(t)
			h, err := handlers.New(queries, &config.Config{
				BaseDomain:    "example.com",
				ContentDomain: "example-content.net",
				DataDir:       t.TempDir(),
			}, nil, slog.New(slog.DiscardHandler), nil)
			if err != nil {
				t.Fatalf("handlers.New: %v", err)
			}
			requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
				return auth.RequireAuthAPI(queries.Queries, next)
			}
			mux := NewMux(h, requireAuthAPI, slog.New(slog.DiscardHandler), http.NotFoundHandler(), nil)

			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.Host = tt.host
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if got := rec.Header().Get("X-Frame-Options"); got != tt.wantFrame {
				t.Errorf("GET %s/: X-Frame-Options = %q, want %q", tt.host, got, tt.wantFrame)
			}
			if tt.wantFrame == "" && rec.Header().Get("Content-Security-Policy") == securityCSP {
				t.Errorf("GET %s/: got the console's Content-Security-Policy", tt.host)
			}
		})
	}
}

func TestNewMuxAuthenticatedSession(t *testing.T) {
	_, queries := dbtest.New(t)
	h, err := handlers.New(queries, &config.Config{}, nil, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatalf("handlers.New: %v", err)
	}
	requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
		return auth.RequireAuthAPI(queries.Queries, next)
	}
	mux := NewMux(h, requireAuthAPI, slog.New(slog.DiscardHandler), http.NotFoundHandler(), nil)

	auth.Setup("test-session-secret-at-least-32-bytes-long")
	org := dbtest.CreateOrg(t, queries.Queries, "acme")
	user := dbtest.CreateUser(t, queries.Queries, org.ID, handlers.RoleOwner)
	storeRec := httptest.NewRecorder()
	if err := auth.StoreUserSession(storeRec, httptest.NewRequest(http.MethodGet, "/", nil), user.ID); err != nil {
		t.Fatalf("StoreUserSession: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/session", nil)
	for _, c := range storeRec.Result().Cookies() {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
}

func TestNewMuxBodyLimit(t *testing.T) {
	_, queries := dbtest.New(t)
	h, err := handlers.New(queries, &config.Config{}, nil, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatalf("handlers.New: %v", err)
	}
	requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
		return auth.RequireAuthAPI(queries.Queries, next)
	}
	mux := NewMux(h, requireAuthAPI, slog.New(slog.DiscardHandler), http.NotFoundHandler(), nil)

	auth.Setup("test-session-secret-at-least-32-bytes-long")
	org := dbtest.CreateOrg(t, queries.Queries, "acme")
	user := dbtest.CreateUser(t, queries.Queries, org.ID, handlers.RoleOwner)
	storeRec := httptest.NewRecorder()
	if err := auth.StoreUserSession(storeRec, httptest.NewRequest(http.MethodGet, "/", nil), user.ID); err != nil {
		t.Fatalf("StoreUserSession: %v", err)
	}

	tests := []struct {
		name    string
		content int
		want    int
	}{
		{"under limit", 1024, http.StatusOK},
		{"over limit", maxConsoleBodyBytes, http.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, _ := json.Marshal(map[string]string{"content": "\"" + string(bytes.Repeat([]byte("a"), tt.content)) + "\""})
			req := httptest.NewRequest(http.MethodPost, "/api/hujson/format", bytes.NewReader(body))
			for _, c := range storeRec.Result().Cookies() {
				req.AddCookie(c)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d", rec.Code, tt.want)
			}
		})
	}
}

func TestNewMuxCrossOriginProtection(t *testing.T) {
	mux := newTestMux(t)

	tests := []struct {
		name    string
		method  string
		headers map[string]string
		forbid  bool
	}{
		{"same-site post", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-site"}, true},
		{"cross-site post", http.MethodPost, map[string]string{"Sec-Fetch-Site": "cross-site"}, true},
		{"sibling origin post", http.MethodPost, map[string]string{"Origin": "https://acme.example.com"}, true},
		{"same-origin post", http.MethodPost, map[string]string{"Sec-Fetch-Site": "same-origin"}, false},
		{"non-browser post", http.MethodPost, nil, false},
		{"same-site get", http.MethodGet, map[string]string{"Sec-Fetch-Site": "same-site"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(tt.method, "https://example.com/api/logout", nil)
			for k, v := range tt.headers {
				req.Header.Set(k, v)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if got := rec.Code == http.StatusForbidden; got != tt.forbid {
				t.Errorf("status = %d, forbidden = %v, want %v", rec.Code, got, tt.forbid)
			}
		})
	}
}

// TestNewMuxOverHTTP builds the same mux cmd/ownscale/main.go does, backed
// by a real database, and drives it via httptest.NewServer over real HTTP
// (not the httptest.NewRecorder used by the other tests here). It bypasses real Google OAuth (not practical to
// exercise in CI) by seeding a user and minting its session cookie directly
// via auth.StoreUserSession.
func TestNewMuxOverHTTP(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	_, queries := dbtest.New(t)

	const baseDomain = "srvit.test"

	h, err := handlers.New(queries, &config.Config{
		BaseDomain:    baseDomain,
		DataDir:       t.TempDir(),
		ContentDomain: baseDomain,
		Funnel:        config.FunnelConfig{MaxBodyBytes: 1 << 20},
	}, nil, logger, nil)
	if err != nil {
		t.Fatalf("handlers.New: %v", err)
	}
	auth.Setup("test-session-secret-at-least-32-bytes-long")
	requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
		return auth.RequireAuthAPI(queries.Queries, next)
	}
	mux := NewMux(h, requireAuthAPI, logger, http.NotFoundHandler(), nil)

	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)

	// Seed an org (no headscale started; these are HTTP-layer tests) and a
	// user, and mint its session cookie directly, bypassing the real OAuth
	// redirect flow.
	org := dbtest.CreateOrg(t, queries.Queries, "srvittest")
	user := dbtest.CreateUser(t, queries.Queries, org.ID, handlers.RoleOwner)
	storeRec := httptest.NewRecorder()
	if err := auth.StoreUserSession(storeRec, httptest.NewRequest(http.MethodGet, "/", nil), user.ID); err != nil {
		t.Fatalf("StoreUserSession: %v", err)
	}
	sessionCookies := storeRec.Result().Cookies()

	authedRequest := func(t *testing.T, method, path string, body []byte) *http.Response {
		t.Helper()
		var reqBody io.Reader
		if body != nil {
			reqBody = bytes.NewReader(body)
		}
		req, err := http.NewRequest(method, ts.URL+path, reqBody)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		for _, c := range sessionCookies {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		return resp
	}

	t.Run("GET /api/session returns the seeded user", func(t *testing.T) {
		resp := authedRequest(t, http.MethodGet, "/api/session", nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusOK)
		}
		var body struct {
			User sqlcgen.User `json:"user"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode response: %v", err)
		}
		if body.User.ID != user.ID {
			t.Errorf("session user id = %q, want %q", body.User.ID, user.ID)
		}
	})

	t.Run("POST /api/logout clears the session", func(t *testing.T) {
		logoutResp := authedRequest(t, http.MethodPost, "/api/logout", nil)
		defer logoutResp.Body.Close()
		if logoutResp.StatusCode != http.StatusNoContent {
			t.Fatalf("logout status = %d, want %d", logoutResp.StatusCode, http.StatusNoContent)
		}

		// Replace the session cookies with whatever logout just set
		// (cleared/expired), then confirm a follow-up request 401s.
		sessionCookies = logoutResp.Cookies()
		afterResp := authedRequest(t, http.MethodGet, "/api/session", nil)
		defer afterResp.Body.Close()
		if afterResp.StatusCode != http.StatusUnauthorized {
			t.Errorf("session status after logout = %d, want %d", afterResp.StatusCode, http.StatusUnauthorized)
		}
	})
}

func TestNewMuxDocsContext(t *testing.T) {
	_, queries := dbtest.New(t)
	h, err := handlers.New(queries, &config.Config{
		BaseDomain:    "example.com",
		ContentDomain: "example.com",
		DataDir:       t.TempDir(),
	}, nil, slog.New(slog.DiscardHandler), nil)
	if err != nil {
		t.Fatalf("handlers.New: %v", err)
	}
	requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
		return auth.RequireAuthAPI(queries.Queries, next)
	}
	mux := NewMux(h, requireAuthAPI, slog.New(slog.DiscardHandler), http.NotFoundHandler(), nil)

	auth.Setup("test-session-secret-at-least-32-bytes-long")
	org := dbtest.CreateOrg(t, queries.Queries, "acme")
	user := dbtest.CreateUser(t, queries.Queries, org.ID, handlers.RoleMember)
	storeRec := httptest.NewRecorder()
	if err := auth.StoreUserSession(storeRec, httptest.NewRequest(http.MethodGet, "/", nil), user.ID); err != nil {
		t.Fatalf("StoreUserSession: %v", err)
	}

	tests := []struct {
		name       string
		origin     string
		signedIn   bool
		wantCode   int
		wantOrigin string
	}{
		{"docs origin", "https://example.com", true, http.StatusOK, "https://example.com"},
		{"same origin", "", true, http.StatusOK, ""},
		{"funnel origin", "https://web-acme.example.com", true, http.StatusOK, ""},
		{"docs over http", "http://example.com", true, http.StatusOK, ""},
		{"signed out", "https://example.com", false, http.StatusUnauthorized, "https://example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://console.example.com/api/docs-context", nil)
			if tt.origin != "" {
				req.Header.Set("Origin", tt.origin)
				req.Header.Set("Sec-Fetch-Site", "same-site")
			}
			if tt.signedIn {
				for _, c := range storeRec.Result().Cookies() {
					req.AddCookie(c)
				}
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)

			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tt.wantCode, rec.Body.String())
			}
			if got := rec.Header().Get("Access-Control-Allow-Origin"); got != tt.wantOrigin {
				t.Errorf("Access-Control-Allow-Origin = %q, want %q", got, tt.wantOrigin)
			}
			wantCreds := ""
			if tt.wantOrigin != "" {
				wantCreds = "true"
			}
			if got := rec.Header().Get("Access-Control-Allow-Credentials"); got != wantCreds {
				t.Errorf("Access-Control-Allow-Credentials = %q, want %q", got, wantCreds)
			}
			if tt.wantCode != http.StatusOK {
				return
			}
			var got map[string]string
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if got["loginServer"] != "https://acme.example.com" || got["tailnetName"] != "netacme.example.com" {
				t.Errorf("body = %v, want loginServer https://acme.example.com and tailnetName netacme.example.com", got)
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
				t.Errorf("Cache-Control = %q, want no-store", cc)
			}
		})
	}
}
