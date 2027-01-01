package funnelproxy

import (
	"context"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/tsnet"

	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/hscl/hstest"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// slowConn is a connection that takes until release to close.
type slowConn struct {
	net.Conn
	closing chan struct{}
	release chan struct{}
}

func (c *slowConn) Close() error {
	close(c.closing)
	<-c.release
	return c.Conn.Close()
}

// TestEvictThenCreate: a funnel server only starts once the evicted one is
// closed, as both use the same state directory.
func TestEvictThenCreate(t *testing.T) {
	control := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	t.Cleanup(control.Close)
	backend := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(backend.Close)

	client, _ := newFakeUserPreAuthKeyServer(t)
	pool := NewPool(&fakeQueries{}, &fakeOrgs{client: client}, testConfig(t, 1<<20), slog.New(slog.DiscardHandler))
	pool.upTimeout = 200 * time.Millisecond
	starting := make(chan struct{}, 1)
	pool.controlURL = func(string) (string, error) {
		starting <- struct{}{}
		return control.URL, nil
	}

	srv := &tsnet.Server{Dir: pool.stateDir(testOrg("acme")), ControlURL: control.URL, AuthKey: "tskey-test", Hostname: "evict-test"}
	if err := srv.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	tun := newTunnel(srv)
	conn := &slowConn{closing: make(chan struct{}), release: make(chan struct{})}
	tun.transport.DialContext = func(ctx context.Context, network, _ string) (_ net.Conn, err error) {
		conn.Conn, err = (&net.Dialer{}).DialContext(ctx, network, backend.Listener.Addr().String())
		return conn, err
	}
	// Leaves an idle connection, which closing the tunnel closes first.
	resp, err := (&http.Client{Transport: tun.transport}).Get(backend.URL)
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	// Read to the end, or the transport closes the connection right away.
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	pool.funnel("acme").tun = tun

	evicted := make(chan struct{})
	go func() {
		defer close(evicted)
		pool.Evict("acme")
	}()
	<-conn.closing
	created := make(chan struct{})
	go func() {
		defer close(created)
		_, _ = pool.getOrCreateServer(t.Context(), testOrg("acme"), client) // times out: control never answers
	}()

	select {
	case <-starting:
		t.Error("a server starts while the evicted one is still open")
		close(conn.release)
	case <-time.After(time.Second):
		close(conn.release)
		select {
		case <-starting:
		case <-time.After(10 * time.Second):
			t.Error("no server starts after the evicted one closed")
		}
	}
	<-created
	<-evicted
}

// TestStopDuringCreate: the funnel works after its organization's headscale
// stopped while the funnel server was being created.
func TestStopDuringCreate(t *testing.T) {
	tests := []struct {
		name string
		// stop returns the organization whose funnel must work afterwards.
		stop func(t *testing.T, svc *orgs.Service, org sqlcgen.Organization) sqlcgen.Organization
	}{
		{"restart", func(t *testing.T, svc *orgs.Service, org sqlcgen.Organization) sqlcgen.Organization {
			if err := svc.ForOrg(org).Restart(t.Context()); err != nil {
				t.Errorf("Restart: %v", err)
			}
			return org
		}},
		{"delete and reuse the subdomain", func(t *testing.T, svc *orgs.Service, org sqlcgen.Organization) sqlcgen.Organization {
			if err := svc.ForOrg(org).Delete(t.Context()); err != nil {
				t.Errorf("Delete: %v", err)
			}
			org, err := svc.Create(t.Context(), org.Subdomain)
			if err != nil {
				t.Errorf("Create: %v", err)
			}
			return org
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, pool, org := newRealPool(t)
			// The pool lists the machines once its server is up, but not cached.
			stop := sync.OnceValue(func() sqlcgen.Organization { return tt.stop(t, svc, org) })
			proxied := proxyHeadscale(t, pool, org, func(r *http.Request) {
				if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/nodes") {
					stop()
				}
			})
			// May fail, as long as the next one works.
			_, _ = pool.getOrCreateServer(t.Context(), org, proxied)

			org = stop()
			client, err := svc.Ensure(t.Context(), org.ID)
			if err != nil {
				t.Fatalf("Ensure: %v", err)
			}
			tun, err := pool.getOrCreateServer(t.Context(), org, client)
			if err != nil {
				t.Fatalf("getOrCreateServer: %v", err)
			}
			if err := seesNewMachine(t, pool, org, tun, client, 10*time.Second); err != nil {
				t.Errorf("the funnel can't reach a machine of its organization: %v", err)
			}
		})
	}
}

// seesNewMachine adds a machine to org and waits until tun can route to it.
func seesNewMachine(t *testing.T, pool *Pool, org sqlcgen.Organization, tun *tunnel, client *hscl.Client, timeout time.Duration) error {
	t.Helper()
	user, err := client.CreateUser(t.Context(), hscl.CreateUserParams{Name: "alice"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	key := hstest.PendingNode(t, orgs.SocketPath(pool.dataDir, org.DataDir), "web")
	node, err := client.RegisterNode(t.Context(), user.ID, key)
	if err != nil {
		t.Fatalf("RegisterNode: %v", err)
	}
	for deadline := time.Now().Add(timeout); ; time.Sleep(50 * time.Millisecond) {
		if _, err = tun.peerIP(t.Context(), node.ID); err == nil || time.Now().After(deadline) {
			return err
		}
	}
}

// newRealPool returns a Pool serving organization acme, whose headscale runs.
func newRealPool(t *testing.T) (*orgs.Service, *Pool, sqlcgen.Organization) {
	t.Helper()
	derpMap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"Regions":{"900":{"RegionID":900,"RegionCode":"test","Nodes":[{"Name":"900a","RegionID":900,"HostName":"derp.invalid"}]}}}`))
	}))
	t.Cleanup(derpMap.Close)
	_, queries := dbtest.New(t)
	cfg := testConfig(t, 1<<20)
	cfg.DataDir = hstest.TempDir(t)
	cfg.FastOrgs = true
	cfg.ContentDomain = cfg.BaseDomain
	cfg.DERPMapURL = derpMap.URL
	logger := slog.New(slog.DiscardHandler)
	svc, err := orgs.NewService(queries, cfg, "https://auth.example.com", logger, nil)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close(context.Background()) })
	pool := NewPool(queries, svc, cfg, logger)
	pool.upTimeout = 8 * time.Second
	t.Cleanup(pool.Close)
	svc.OnStop(pool.Evict)
	org, err := svc.Create(t.Context(), "acme")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := svc.Ensure(t.Context(), org.ID); err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	return svc, pool, org
}

// proxyHeadscale returns a client of org's headscale that runs before ahead of
// each request.
func proxyHeadscale(t *testing.T, pool *Pool, org sqlcgen.Organization, before func(*http.Request)) *hscl.Client {
	t.Helper()
	sock := orgs.SocketPath(pool.dataDir, org.DataDir)
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme = "http"
			r.Out.URL.Host = "headscale"
		},
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		},
		ErrorLog: log.New(io.Discard, "", 0),
	}
	return hscl.NewUnix(hstest.Socket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		before(r)
		proxy.ServeHTTP(w, r)
	})))
}
