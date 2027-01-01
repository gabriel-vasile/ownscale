package funnelproxy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"

	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/hscl/hstest"
	"golang.org/x/time/rate"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
)

func TestParseHost(t *testing.T) {
	const base = "example.com"
	tests := []struct {
		name          string
		host          string
		wantLabel     string
		wantSubdomain string
		wantOK        bool
	}{
		{"valid funnel host", "web-acme.example.com", "web", "acme", true},
		{"valid with port", "web-acme.example.com:443", "web", "acme", true},
		{"uppercase normalized", "WEB-ACME.example.com", "web", "acme", true},
		{"plain org subdomain, only one label", "acme.example.com", "", "", false},
		{"unrelated domain", "evil.com", "", "", false},
		{"empty label", "-acme.example.com", "", "", false},
		{"empty subdomain", "web-.example.com", "", "", false},
		{"bare base domain", "example.com", "", "", false},
		{"node name", "my-pc.netacme.example.com", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			label, subdomain, ok := ParseHost(tt.host, base)
			if ok != tt.wantOK || label != tt.wantLabel || subdomain != tt.wantSubdomain {
				t.Errorf("ParseHost(%q, %q) = (%q, %q, %v), want (%q, %q, %v)",
					tt.host, base, label, subdomain, ok, tt.wantLabel, tt.wantSubdomain, tt.wantOK)
			}
		})
	}
}

// fakeQueries is a funnelproxy.Queries test double backed by an in-memory
// map, avoiding the need for a real sqlite-backed *db.TxQueries in these
// unit tests.
type fakeQueries struct {
	routes map[string]sqlcgen.FunnelRoute // keyed by "subdomain/label"
	err    error
}

func (f *fakeQueries) GetFunnelRouteBySubdomainAndLabel(_ context.Context, arg sqlcgen.GetFunnelRouteBySubdomainAndLabelParams) (sqlcgen.GetFunnelRouteBySubdomainAndLabelRow, error) {
	if f.err != nil {
		return sqlcgen.GetFunnelRouteBySubdomainAndLabelRow{}, f.err
	}
	route, ok := f.routes[arg.Subdomain+"/"+arg.Label]
	if !ok {
		return sqlcgen.GetFunnelRouteBySubdomainAndLabelRow{}, sql.ErrNoRows
	}
	return sqlcgen.GetFunnelRouteBySubdomainAndLabelRow{FunnelRoute: route, Organization: testOrg(arg.Subdomain)}, nil
}

// testOrg returns an organization whose ID equals its subdomain.
func testOrg(subdomain string) sqlcgen.Organization {
	return sqlcgen.Organization{ID: subdomain, Subdomain: subdomain, DataDir: subdomain}
}

// fakeOrgs is an Orgs test double; every organization's headscale runs on
// the same port.
type fakeOrgs struct {
	client *hscl.Client
	err    error
}

func (f *fakeOrgs) LookupPort(string) (int, bool) { return 19999, true }

func (f *fakeOrgs) Client(string) (*hscl.Client, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.client, nil
}

func TestServeHTTPRouteNotFound(t *testing.T) {
	pool := NewPool(&fakeQueries{routes: map[string]sqlcgen.FunnelRoute{}}, &fakeOrgs{}, testConfig(t, 1<<20), slog.New(slog.DiscardHandler))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	pool.ServeHTTP(rec, req, "ghost", "acme")

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestServeHTTPQueriesError(t *testing.T) {
	pool := NewPool(&fakeQueries{err: errors.New("boom")}, &fakeOrgs{}, testConfig(t, 1<<20), slog.New(slog.DiscardHandler))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	pool.ServeHTTP(rec, req, "web", "acme")

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusInternalServerError)
	}
}

func TestPeerIP(t *testing.T) {
	st := &ipnstate.Status{Peer: map[key.NodePublic]*ipnstate.PeerStatus{
		key.NewNode().Public(): {ID: "1", TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}},
		key.NewNode().Public(): {ID: "2", TailscaleIPs: []netip.Addr{netip.MustParseAddr("fd7a:115c::1"), netip.MustParseAddr("100.64.0.2")}},
		key.NewNode().Public(): {ID: "3"},
	}}
	tests := []struct {
		nodeID  string
		wantIP  string
		wantErr bool
	}{
		{"1", "100.64.0.1", false},
		{"2", "100.64.0.2", false}, // prefers IPv4 even when listed second
		{"3", "", true},
		{"ghost", "", true},
	}
	for _, tt := range tests {
		ip, err := peerIP(st, tt.nodeID)
		if (err != nil) != tt.wantErr {
			t.Errorf("peerIP(%q): err = %v, wantErr %v", tt.nodeID, err, tt.wantErr)
		}
		if ip != tt.wantIP {
			t.Errorf("peerIP(%q) = %q, want %q", tt.nodeID, ip, tt.wantIP)
		}
	}
}

// fakeTunnel stands in for tsnet: node "1" is in the netmap and every dial
// reaches backend.
func fakeTunnel(backend *httptest.Server) *tunnel {
	return &tunnel{
		transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, backend.Listener.Addr().String())
			},
		},
		status: func(context.Context) (*ipnstate.Status, error) {
			return &ipnstate.Status{Peer: map[key.NodePublic]*ipnstate.PeerStatus{
				key.NewNode().Public(): {ID: "1", TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}},
			}}, nil
		},
	}
}

func TestServeHTTP(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, err := io.Copy(io.Discard, r.Body); err != nil {
			return
		}
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(backend.Close)
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()

	const maxBody = 1024
	tests := []struct {
		name     string
		targetID string
		asleep   bool
		down     bool // the target machine refuses connections
		limits   *orgLimits
		body     io.Reader
		chunked  bool
		want     int
		wantPage string // message on the HTML error page, if one is expected
	}{
		{name: "ok", targetID: "1", want: http.StatusOK},
		{name: "body at limit", targetID: "1", body: strings.NewReader(strings.Repeat("a", maxBody)), want: http.StatusOK},
		{name: "asleep org not woken", targetID: "1", asleep: true, want: http.StatusServiceUnavailable, wantPage: msgOffline},
		{name: "target not in netmap", targetID: "2", want: http.StatusBadGateway, wantPage: msgUnreachable},
		{name: "target unreachable", targetID: "1", down: true, want: http.StatusBadGateway, wantPage: msgUnreachable},
		{name: "body over limit", targetID: "1", body: strings.NewReader(strings.Repeat("a", maxBody+1)), want: http.StatusRequestEntityTooLarge, wantPage: msgBodyTooLarge},
		{name: "chunked body over limit", targetID: "1", body: strings.NewReader(strings.Repeat("a", maxBody+1)), chunked: true, want: http.StatusRequestEntityTooLarge, wantPage: msgBodyTooLarge},
		{
			name: "rate limited", targetID: "1",
			limits:   &orgLimits{rate: rate.NewLimiter(0, 0), inFlight: make(chan struct{}, 1)},
			want:     http.StatusTooManyRequests,
			wantPage: msgTooManyRequests,
		},
		{
			name: "too many in flight", targetID: "1",
			limits:   &orgLimits{rate: rate.NewLimiter(rate.Inf, 0), inFlight: make(chan struct{})},
			want:     http.StatusTooManyRequests,
			wantPage: msgTooManyRequests,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			queries := &fakeQueries{routes: map[string]sqlcgen.FunnelRoute{
				"acme/web": {ID: "1", Label: "web", TargetNodeID: tt.targetID, TargetPort: 8080},
			}}
			hs := &fakeOrgs{}
			if tt.asleep {
				hs.err = errors.New("organization not running")
			}
			pool := NewPool(queries, hs, testConfig(t, maxBody), slog.New(slog.DiscardHandler))
			pool.funnel("acme").tun = fakeTunnel(backend)
			if tt.down {
				pool.funnel("acme").tun = fakeTunnel(down)
			}
			if tt.limits != nil {
				pool.limits["acme"] = tt.limits
			}

			req := httptest.NewRequest(http.MethodPost, "/", tt.body)
			if tt.chunked {
				req.ContentLength = -1
			}
			rec := httptest.NewRecorder()
			pool.ServeHTTP(rec, req, "web", "acme")
			if rec.Code != tt.want {
				t.Errorf("status = %d, want %d, body=%q", rec.Code, tt.want, rec.Body.String())
			}
			if tt.wantPage != "" {
				if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
					t.Errorf("Content-Type = %q, want text/html", ct)
				}
				if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "style-src 'unsafe-inline'") {
					t.Errorf("Content-Security-Policy = %q, want inline styles allowed", csp)
				}
				if !strings.Contains(rec.Body.String(), template.HTMLEscapeString(tt.wantPage)) {
					t.Errorf("body = %q, want it to contain %q", rec.Body.String(), tt.wantPage)
				}
				if link := "https://example.com/docs/features/funnels/"; !strings.Contains(rec.Body.String(), link) {
					t.Errorf("body = %q, want a link to %q", rec.Body.String(), link)
				}
			}
		})
	}
}

// TestServeHTTPRemovesTailscaleHeaders checks that a visitor can't pass for a
// tailnet user, and that other headers reach the target.
func TestServeHTTPRemovesTailscaleHeaders(t *testing.T) {
	var got http.Header
	backend := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
	}))
	t.Cleanup(backend.Close)
	queries := &fakeQueries{routes: map[string]sqlcgen.FunnelRoute{
		"acme/web": {ID: "1", Label: "web", TargetNodeID: "1", TargetPort: 8080},
	}}
	pool := NewPool(queries, &fakeOrgs{}, testConfig(t, 1024), slog.New(slog.DiscardHandler))
	pool.funnel("acme").tun = fakeTunnel(backend)

	forged := []string{"Tailscale-User-Login", "tailscale-user-name", "Tailscale-User-Profile-Pic", "Tailscale-App-Capabilities", "Tailscale_User_Login"}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, name := range forged {
		req.Header.Set(name, "forged")
	}
	req.Header.Set("Authorization", "Bearer token")
	rec := httptest.NewRecorder()
	pool.ServeHTTP(rec, req, "web", "acme")

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
	}
	for name, values := range got {
		if slices.Contains(values, "forged") {
			t.Errorf("target received %s", name)
		}
	}
	if v := got.Get("Authorization"); v != "Bearer token" {
		t.Errorf("Authorization = %q, want it unchanged", v)
	}
}

// testConfig returns a config whose funnel limits only restrict the body size.
func testConfig(t *testing.T, maxBody int64) *config.Config {
	return &config.Config{
		DataDir:    t.TempDir(),
		BaseDomain: "example.com",
		Funnel:     config.FunnelConfig{MaxBodyBytes: maxBody, RatePerSecond: float64(rate.Inf), RateBurst: 1, MaxConcurrent: 1024},
	}
}

func TestServeHTTPLimitsFromConfig(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(backend.Close)
	queries := &fakeQueries{routes: map[string]sqlcgen.FunnelRoute{
		"acme/web": {ID: "1", Label: "web", TargetNodeID: "1", TargetPort: 8080},
	}}
	cfg := testConfig(t, 1<<20)
	cfg.Funnel.RatePerSecond = 0.001
	cfg.Funnel.MaxConcurrent = 1
	pool := NewPool(queries, &fakeOrgs{}, cfg, slog.New(slog.DiscardHandler))
	pool.funnel("acme").tun = fakeTunnel(backend)

	for i, want := range []int{http.StatusOK, http.StatusTooManyRequests} {
		rec := httptest.NewRecorder()
		pool.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil), "web", "acme")
		if rec.Code != want {
			t.Errorf("request %d: status = %d, want %d", i+1, rec.Code, want)
		}
	}
}

// fakeHeadscale records the headscale user and pre-auth key calls the funnel makes.
type fakeHeadscale struct {
	mu          sync.Mutex
	createdUser bool
	keyBodies   []clientv0.CreateAuthKeyBody
	revokedKeys []string
}

// newFakeUserPreAuthKeyServer builds a fake implementing headscale's user
// and auth key endpoints. existingUsers is the GET users answer.
func newFakeUserPreAuthKeyServer(t *testing.T, existingUsers ...clientv0.User) (*hscl.Client, *fakeHeadscale) {
	t.Helper()
	f := &fakeHeadscale{}
	const v0 = "/api/headscale/v0"
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+v0+"/users", func(w http.ResponseWriter, r *http.Request) {
		hstest.Answer(w, http.StatusOK, clientv0.UserList{Users: existingUsers})
	})
	mux.HandleFunc("POST "+v0+"/users", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.createdUser = true
		f.mu.Unlock()
		hstest.Answer(w, http.StatusCreated, clientv0.User{Id: "99", Name: AgentHeadscaleUserName})
	})
	mux.HandleFunc("POST "+v0+"/auth-keys", func(w http.ResponseWriter, r *http.Request) {
		var body clientv0.CreateAuthKeyBody
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode auth key body: %v", err)
		}
		f.mu.Lock()
		f.keyBodies = append(f.keyBodies, body)
		f.mu.Unlock()
		hstest.Answer(w, http.StatusCreated, clientv0.CreatedAuthKey{Id: "1", Key: "fake-key"})
	})
	mux.HandleFunc("DELETE "+v0+"/auth-keys/{id}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.revokedKeys = append(f.revokedKeys, r.PathValue("id"))
		f.mu.Unlock()
		w.WriteHeader(http.StatusNoContent)
	})
	return hscl.NewUnix(hstest.Socket(t, mux)), f
}

func TestEnsureFunnelAuthKey(t *testing.T) {
	funnelUser := clientv0.User{Id: "5", Name: AgentHeadscaleUserName}
	oidcMember := clientv0.User{Id: "7", Name: AgentHeadscaleUserName, ProviderId: "https://ownscale.test/abc"}
	tests := []struct {
		name          string
		users         []clientv0.User
		wantUser      string
		wantNewCreate bool
	}{
		{"no users", nil, "99", true},
		{"existing funnel user", []clientv0.User{funnelUser}, "5", false},
		{"only an OIDC member with the funnel name", []clientv0.User{oidcMember}, "99", true},
		{"OIDC member listed before the funnel user", []clientv0.User{oidcMember, funnelUser}, "5", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client, f := newFakeUserPreAuthKeyServer(t, tt.users...)
			if _, err := ensureFunnelAuthKey(t.Context(), client); err != nil {
				t.Fatalf("ensureFunnelAuthKey: %v", err)
			}
			if f.createdUser != tt.wantNewCreate {
				t.Errorf("created user = %v, want %v", f.createdUser, tt.wantNewCreate)
			}
			if len(f.keyBodies) != 1 {
				t.Fatalf("minted %d keys, want 1", len(f.keyBodies))
			}
			key := f.keyBodies[0]
			if key.UserId == nil || *key.UserId != tt.wantUser {
				t.Errorf("key user = %v, want %q", key.UserId, tt.wantUser)
			}
			if key.Reusable != nil && *key.Reusable {
				t.Error("key is reusable, want single-use")
			}
			if key.Expiry == nil {
				t.Fatal("key has no expiry")
			}
			if until := time.Until(*key.Expiry); until <= 0 || until > funnelAuthKeyValidity {
				t.Errorf("key expires in %s, want within %s", until, funnelAuthKeyValidity)
			}
		})
	}
}

// TestGetOrCreateServerConcurrentDedup guards against the race where a
// burst of simultaneous requests for a brand-new funnel each
// mint their own preauth key and start their own tsnet.Server against the
// same on-disk state directory.
func TestGetOrCreateServerConcurrentDedup(t *testing.T) {
	client, f := newFakeUserPreAuthKeyServer(t)
	pool := NewPool(&fakeQueries{}, &fakeOrgs{client: client}, testConfig(t, 1<<20), slog.New(slog.DiscardHandler))
	pool.upTimeout = 200 * time.Millisecond

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	const concurrency = 8
	errs := make([]error, concurrency)
	var wg sync.WaitGroup
	wg.Add(concurrency)
	for i := range concurrency {
		go func() {
			defer wg.Done()
			_, err := pool.getOrCreateServer(ctx, testOrg("acme"), client)
			errs[i] = err
		}()
	}
	wg.Wait()

	for i, err := range errs {
		if err == nil {
			t.Errorf("getOrCreateServer[%d]: got nil error, want a dial/lookup failure (ControlURL is unreachable in this test)", i)
		}
	}
	if got := len(f.keyBodies); got != 1 {
		t.Errorf("preauthkey minted %d times across %d concurrent callers, want exactly 1 (dedup failed)", got, concurrency)
	}
}

// TestGetOrCreateServerUpTimeout guards against a stuck tsnet registration
// hanging getOrCreateServer.
func TestGetOrCreateServerUpTimeout(t *testing.T) {
	blockServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // never respond; only unblocks when the client gives up
	}))
	t.Cleanup(blockServer.Close)

	client, f := newFakeUserPreAuthKeyServer(t)
	pool := NewPool(&fakeQueries{}, &fakeOrgs{client: client}, testConfig(t, 1<<20), slog.New(slog.DiscardHandler))
	pool.upTimeout = 200 * time.Millisecond
	pool.controlURL = func(string) (string, error) { return blockServer.URL, nil }

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	start := time.Now()
	_, err := pool.getOrCreateServer(ctx, testOrg("bbbb"), client)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("getOrCreateServer: got nil error, want a bounded timeout error (ControlURL never responds)")
	}
	if elapsed > 5*time.Second {
		t.Errorf("getOrCreateServer took %s to return, want well under upTimeout=%s plus overhead (it should not hang indefinitely)", elapsed, pool.upTimeout)
	}
	if len(f.revokedKeys) != 1 || f.revokedKeys[0] != "1" {
		t.Errorf("revoked pre-auth keys = %v, want [1] even though Up failed", f.revokedKeys)
	}
}

func TestEvict(t *testing.T) {
	// A never-answering control server: the tsnet.Servers only need to be
	// started so Evict can close them.
	control := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(control.Close)
	newServer := func() *tsnet.Server {
		srv := &tsnet.Server{Dir: t.TempDir(), ControlURL: control.URL, AuthKey: "tskey-test", Hostname: "evict-test"}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		return srv
	}

	pool := NewPool(&fakeQueries{}, &fakeOrgs{}, testConfig(t, 1<<20), slog.New(slog.DiscardHandler))
	pool.funnel("aaaa").tun = newTunnel(newServer())
	pool.funnel("bbbb").tun = newTunnel(newServer())

	pool.Evict("aaaa")
	pool.Evict("unknown")

	if pool.funnel("aaaa").tun != nil {
		t.Error("aaaa still cached after Evict")
	}
	if pool.funnel("bbbb").tun == nil {
		t.Error("bbbb was evicted, want it left alone")
	}
}

func TestForget(t *testing.T) {
	control := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(control.Close)

	pool := NewPool(&fakeQueries{}, &fakeOrgs{}, testConfig(t, 1<<20), slog.New(slog.DiscardHandler))
	for _, sub := range []string{"aaaa", "bbbb"} {
		srv := &tsnet.Server{Dir: pool.stateDir(testOrg(sub)), ControlURL: control.URL, AuthKey: "tskey-test", Hostname: "forget-test"}
		if err := srv.Start(); err != nil {
			t.Fatalf("Start: %v", err)
		}
		t.Cleanup(func() { _ = srv.Close() })
		pool.funnel(sub).tun = newTunnel(srv)
	}

	if err := pool.Forget(testOrg("aaaa")); err != nil {
		t.Fatalf("Forget(aaaa): %v", err)
	}
	if err := pool.Forget(testOrg("unknown")); err != nil {
		t.Errorf("Forget(unknown): %v", err)
	}

	if pool.funnel("aaaa").tun != nil {
		t.Error("aaaa still cached after Forget")
	}
	if _, err := os.Stat(pool.stateDir(testOrg("aaaa"))); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("aaaa state dir still exists after Forget: %v", err)
	}
	if pool.funnel("bbbb").tun == nil {
		t.Error("bbbb was forgotten, want it left alone")
	}
	if _, err := os.Stat(pool.stateDir(testOrg("bbbb"))); err != nil {
		t.Errorf("bbbb state dir: %v", err)
	}
}

func TestServeHTTPReusesConnections(t *testing.T) {
	var newConns atomic.Int32
	backend := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	backend.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			newConns.Add(1)
		}
	}
	backend.Start()
	t.Cleanup(backend.Close)

	queries := &fakeQueries{routes: map[string]sqlcgen.FunnelRoute{
		"acme/web": {ID: "1", Label: "web", TargetNodeID: "1", TargetPort: 8080},
	}}
	pool := NewPool(queries, &fakeOrgs{}, testConfig(t, 1<<20), slog.New(slog.DiscardHandler))
	pool.funnel("acme").tun = fakeTunnel(backend)
	t.Cleanup(pool.Close)

	for i := range 3 {
		rec := httptest.NewRecorder()
		pool.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil), "web", "acme")
		if rec.Code != http.StatusOK || rec.Body.String() != "ok" {
			t.Fatalf("request %d: status = %d, body = %q", i, rec.Code, rec.Body.String())
		}
	}
	if n := newConns.Load(); n != 1 {
		t.Errorf("backend saw %d connections, want 1 reused", n)
	}
}

// TestPrepareFunnelNode runs against a real headscale: afterwards, the org's
// only funnel machine is the running one, named after the funnel and with a
// key that doesn't expire.
func TestPrepareFunnelNode(t *testing.T) {
	type node struct {
		user, name string
		self       bool
	}
	tests := []struct {
		name  string
		nodes []node
		want  []string // remaining machines, as "user/givenName"
	}{
		{
			name:  "only the running funnel",
			nodes: []node{{AgentHeadscaleUserName, "ownscale-agent", true}},
			want:  []string{"ownscale-agent/ownscale-agent"},
		},
		{
			name: "orphans from lost state",
			nodes: []node{
				{AgentHeadscaleUserName, "ownscale-agent", false},
				{AgentHeadscaleUserName, "ownscale-agent-1", false},
				{AgentHeadscaleUserName, "ownscale-agent-2", true},
			},
			want: []string{"ownscale-agent/ownscale-agent"},
		},
		{
			name: "members' machines are kept",
			nodes: []node{
				{"alice", "ownscale-agent", false},
				{"alice", "laptop", false},
				{AgentHeadscaleUserName, "ownscale-agent-1", true},
			},
			want: []string{"alice/laptop", "alice/ownscale-agent", "ownscale-agent/ownscale-agent-1"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := t.Context()
			sock := hstest.Headscale(t)
			client := hscl.NewUnix(sock)
			userIDs := map[string]string{}
			for _, user := range []string{AgentHeadscaleUserName, "alice"} {
				u, err := client.CreateUser(ctx, hscl.CreateUserParams{Name: user})
				if err != nil {
					t.Fatal(err)
				}
				userIDs[user] = u.ID
			}
			var selfID string
			for _, n := range tt.nodes {
				registered, err := client.RegisterNode(ctx, userIDs[n.user], hstest.PendingNode(t, sock, n.name))
				if err != nil {
					t.Fatalf("RegisterNode(%q): %v", n.name, err)
				}
				if err := client.SetNodeExpiry(ctx, registered.ID, time.Now().Add(time.Hour)); err != nil {
					t.Fatal(err)
				}
				if n.self {
					selfID = registered.ID
				}
			}

			if err := prepareFunnelNode(ctx, client, "aaaa", selfID); err != nil {
				t.Fatalf("prepareFunnelNode: %v", err)
			}

			nodes, err := client.ListNodes(ctx)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, n := range nodes {
				got = append(got, n.User.Name+"/"+n.GivenName)
				if expires := n.Expiry != nil; expires == (n.ID == selfID) {
					t.Errorf("%s: key expires = %v, want only members' keys to", n.GivenName, expires)
				}
			}
			slices.Sort(got)
			if !slices.Equal(got, tt.want) {
				t.Errorf("machines = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestPrepareFunnelNodeListError(t *testing.T) {
	client := hscl.NewUnix(filepath.Join(t.TempDir(), "missing.sock"))
	if err := prepareFunnelNode(t.Context(), client, "aaaa", "1"); err == nil {
		t.Error("prepareFunnelNode with an unreachable headscale: want error")
	}
}
