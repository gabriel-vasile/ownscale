package server

import (
	"bufio"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"time"

	"github.com/gabriel-vasile/ownscale/orgs"
)

// orgProxy reverse-proxies requests to organizations' headscales.
type orgProxy struct {
	baseDomain string
	resolve    func(ctx context.Context, subdomain string) (orgID string, err error)
	transport  *http.Transport
	logger     *slog.Logger
}

// proxyIdleConnTimeout is how long an idle keep-alive connection to an
// organization's headscale is kept.
const proxyIdleConnTimeout = 90 * time.Second

// newOrgProxy builds an orgProxy. resolve returns the ID of a subdomain's
// organization, and dial connects to an organization's in-process headscale
// instance. A subdomain without an organization (orgs.ErrUnknownOrg) gets a
// 404, a client using too many of them (orgs.ErrClientLimit) a 429, and an
// organization that isn't running (orgs.ErrNotRunning) a 503.
func newOrgProxy(baseDomain string,
	resolve func(ctx context.Context, subdomain string) (orgID string, err error),
	dial func(ctx context.Context, orgID string) (net.Conn, error),
	logger *slog.Logger) *orgProxy {
	p := &orgProxy{baseDomain: baseDomain, resolve: resolve, logger: logger}
	p.transport = &http.Transport{
		// The host is the organization's ID, see serve.
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			orgID, _, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			return dial(ctx, orgID)
		},
		// Open connections keep an org awake, so don't hold idle ones.
		IdleConnTimeout: proxyIdleConnTimeout,
	}
	return p
}

// serve proxies r to subdomain's headscale.
func (s *orgProxy) serve(w http.ResponseWriter, r *http.Request, subdomain string) {
	if s.handleKeyCORS(w, r) {
		return
	}

	start := time.Now()
	rec := &proxyRecorder{ResponseWriter: w, status: http.StatusOK}
	fail := func(w http.ResponseWriter, r *http.Request, err error) {
		// Scanners try made-up subdomains, so these aren't worth a warning.
		if errors.Is(err, orgs.ErrUnknownOrg) {
			s.logger.Debug("no organization for subdomain", "subdomain", subdomain, "method", r.Method, "path", r.URL.Path)
			http.Error(w, "organization not found", http.StatusNotFound)
			return
		}
		if errors.Is(err, orgs.ErrClientLimit) {
			http.Error(w, orgs.ErrClientLimit.Error(), http.StatusTooManyRequests)
			return
		}
		s.logger.Warn("proxy to organization failed", "subdomain", subdomain, "method", r.Method, "path", r.URL.Path, "error", err)
		if errors.Is(err, orgs.ErrNotRunning) {
			http.Error(w, "organization not available", http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusBadGateway)
	}
	// Checked per request, as pooled connections to an awake org don't dial
	// again.
	if orgID, err := s.resolve(r.Context(), subdomain); err != nil {
		fail(rec, r, err)
	} else {
		proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: orgID})
		proxy.Transport = s.transport
		proxy.ErrorHandler = fail
		proxy.ServeHTTP(rec, r)
	}
	countResponse(hostOrg.String(), rec.status)

	// For an upgraded connection (devices' control connections), this logs
	// once the connection ends, so duration is how long it stayed open.
	s.logger.Debug("proxied organization request",
		"subdomain", subdomain,
		"method", r.Method,
		"path", r.URL.Path,
		"status", rec.status,
		"upgraded", rec.hijacked,
		"remote_addr", r.RemoteAddr,
		"duration", time.Since(start),
	)
}

// keyPath is headscale's machine key endpoint. The console's in-browser
// Tailscale client (see handlers.CreateSSHSession) fetches it from the
// console origin; every other control request it makes is a websocket,
// which isn't subject to CORS.
const keyPath = "/key"

// handleKeyCORS answers the console origin's preflight of /key. headscale
// itself lets any origin GET /key, so setting the header on a GET too would
// send two values, which browsers refuse. It reports whether the request is
// fully handled.
func (s *orgProxy) handleKeyCORS(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Path != keyPath {
		return false
	}
	console := "https://" + orgs.ConsoleDomain(s.baseDomain)
	w.Header().Add("Vary", "Origin")
	if r.Header.Get("Origin") != console || r.Method != http.MethodOptions {
		return false
	}
	w.Header().Set("Access-Control-Allow-Origin", console)
	w.Header().Set("Access-Control-Allow-Methods", "GET, OPTIONS")
	w.WriteHeader(http.StatusNoContent)
	return true
}

// proxyRecorder records the status a proxied request got. ReverseProxy
// answers protocol upgrades on the hijacked connection instead of through
// WriteHeader, so Hijack records those.
type proxyRecorder struct {
	http.ResponseWriter
	status   int
	hijacked bool
}

func (r *proxyRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *proxyRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(r.ResponseWriter).Hijack()
	if err == nil {
		r.hijacked = true
		r.status = http.StatusSwitchingProtocols
	}
	return conn, brw, err
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *proxyRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}
