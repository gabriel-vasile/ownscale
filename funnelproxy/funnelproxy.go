// Package funnelproxy implements the "funnel" feature's public-internet
// side: an in-process reverse proxy that terminates funnel requests
// forwarded by Caddy (see etc/caddy/Caddyfile's "*.*.{$BASE_DOMAIN}" site
// block) and forwards them into the target organization's tailnet, using
// an embedded tailscale.com/tsnet client in place of a real device's own
// tailscaled.
package funnelproxy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
	"golang.org/x/time/rate"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/netns"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"

	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
	"github.com/gabriel-vasile/ownscale/errorpage"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// AgentHeadscaleUserName is the headscale user owning each org's funnel node.
// It's reserved: members are never given this name.
const AgentHeadscaleUserName = "ownscale-agent"

func IsAgentUser(u *hscl.User) bool {
	return u != nil && u.Name == AgentHeadscaleUserName && u.ProviderID == ""
}

// Queries is the narrow subset of *db.TxQueries the proxy needs.
type Queries interface {
	GetFunnelRouteBySubdomainAndLabel(ctx context.Context, arg sqlcgen.GetFunnelRouteBySubdomainAndLabelParams) (sqlcgen.GetFunnelRouteBySubdomainAndLabelRow, error)
}

// Orgs gives access to running organizations' headscale instances, without
// waking them. Implemented by *orgs.Service.
type Orgs interface {
	Client(orgID string) (*hscl.Client, error)
	// LookupPort returns the TCP port of orgID's headscale instance, or
	// false if none is running.
	LookupPort(orgID string) (int, bool)
}

// Pool proxies incoming funnel HTTP requests into the target
// organization's tailnet. It lazily starts, and caches for the process's
// lifetime, one tsnet.Server per organization that has ever
// received a funnel request.
type Pool struct {
	queries Queries
	orgs    Orgs
	dataDir string
	logger  *slog.Logger

	cfg config.FunnelConfig
	// docsURL is the funnel docs page, linked from error pages.
	docsURL string

	mu      sync.Mutex
	funnels map[string]*orgFunnel // keyed by organization ID
	limits  map[string]*orgLimits // keyed by organization ID

	// starts, by organization ID, makes concurrent requests share one start
	// and its error, rather than each wait for a start of their own.
	starts    singleflight.Group
	upTimeout time.Duration
	// controlURL builds the tsnet ControlURL for an organization ID: its
	// in-process headscale on loopback. Overridden in tests.
	controlURL func(orgID string) (string, error)
}

// orgFunnel is an organization's tsnet.Server.
type orgFunnel struct {
	// dirMu is held while a server starts or closes and while its state
	// directory is deleted, as two servers would corrupt it. That can take
	// long, so it's never taken with Pool.mu held.
	dirMu sync.Mutex

	// The fields below are guarded by Pool.mu.

	// tun is nil until the server started.
	tun *tunnel
	// evicted must be closed before another server starts.
	evicted []*tunnel
	// cancelStart cancels the start in progress, if any.
	cancelStart context.CancelFunc
}

// tunnel is an org's tsnet node and the transport proxying through it,
// shared by all requests so connections to funnel targets are reused.
type tunnel struct {
	srv       *tsnet.Server
	transport *http.Transport
	// status returns srv's netmap; replaced in tests.
	status func(context.Context) (*ipnstate.Status, error)
}

func newTunnel(srv *tsnet.Server) *tunnel {
	return &tunnel{
		srv: srv,
		status: func(ctx context.Context) (*ipnstate.Status, error) {
			lc, err := srv.LocalClient()
			if err != nil {
				return nil, err
			}
			return lc.Status(ctx)
		},
		transport: &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				ctx, cancel := context.WithTimeout(ctx, funnelDialTimeout)
				defer cancel()
				return srv.Dial(ctx, network, addr)
			},
			IdleConnTimeout:       90 * time.Second,
			MaxIdleConnsPerHost:   16,
			ResponseHeaderTimeout: 60 * time.Second,
		},
	}
}

func (t *tunnel) close() error {
	t.transport.CloseIdleConnections()
	if t.srv == nil {
		return nil
	}
	return t.srv.Close()
}

// NewPool builds a Pool. Each org's tsnet.Server keeps its state under
// cfg.DataDir, so it stays the same tailnet node across restarts. cfg.Funnel
// sets the limits, and the error pages link to the docs on cfg.BaseDomain.
func NewPool(queries Queries, orgs Orgs, cfg *config.Config, logger *slog.Logger) *Pool {
	// The symptoms of having this enabled: only funnels from one org work,
	// all others timeout.
	netns.SetEnabled(false)

	return &Pool{
		queries:   queries,
		orgs:      orgs,
		dataDir:   cfg.DataDir,
		logger:    logger,
		cfg:       cfg.Funnel,
		docsURL:   "https://" + cfg.BaseDomain + "/docs/features/funnels/",
		funnels:   make(map[string]*orgFunnel),
		limits:    make(map[string]*orgLimits),
		upTimeout: funnelUpTimeout,
		controlURL: func(orgID string) (string, error) {
			port, ok := orgs.LookupPort(orgID)
			if !ok {
				return "", fmt.Errorf("no headscale instance running for %q", orgID)
			}
			return fmt.Sprintf("http://127.0.0.1:%d", port), nil
		},
	}
}

// funnel returns the state of orgID's funnel. Callers hold p.mu.
func (p *Pool) funnel(orgID string) *orgFunnel {
	f, ok := p.funnels[orgID]
	if !ok {
		f = &orgFunnel{}
		p.funnels[orgID] = f
	}
	return f
}

// Close shuts down every cached tsnet.Server. Intended to be called once,
// at process shutdown.
func (p *Pool) Close() {
	p.mu.Lock()
	ids := slices.Collect(maps.Keys(p.funnels))
	p.mu.Unlock()
	for _, orgID := range ids {
		f, _ := p.detach(orgID)
		f.dirMu.Lock()
		p.closeEvicted(orgID, f)
		f.dirMu.Unlock()
	}
}

// Evict drops orgID's cached tsnet.Server, or gives up on starting it, so the
// next request builds a new one. Needed after the org's headscale stops: the
// client's control connection stays attached to the stopped instance.
func (p *Pool) Evict(orgID string) {
	f, closing := p.detach(orgID)
	if !closing {
		return
	}
	go func() { // can be slow; don't block the caller
		f.dirMu.Lock()
		defer f.dirMu.Unlock()
		p.closeEvicted(orgID, f)
	}()
}

// detach cancels orgID's start in progress and moves its server, if any, to
// the evicted ones. closing reports whether there are any to close.
func (p *Pool) detach(orgID string) (f *orgFunnel, closing bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	f = p.funnel(orgID)
	if f.cancelStart != nil {
		f.cancelStart()
	}
	if f.tun != nil {
		f.evicted = append(f.evicted, f.tun)
		f.tun = nil
	}
	return f, len(f.evicted) > 0
}

// closeEvicted closes the evicted servers of orgID's funnel f. Callers hold
// f.dirMu.
func (p *Pool) closeEvicted(orgID string, f *orgFunnel) {
	p.mu.Lock()
	evicted := f.evicted
	f.evicted = nil
	p.mu.Unlock()
	for _, tun := range evicted {
		if err := tun.close(); err != nil {
			p.logger.Warn("funnel: close tsnet server", "org_id", orgID, "error", err)
		}
	}
}

// Forget drops org's cached tsnet.Server and deletes its on-disk
// state. Call it after the org's funnel node is deleted from headscale, so
// the next funnel registers a new node instead of resuming as the deleted
// one. Closing the server can take seconds.
func (p *Pool) Forget(org sqlcgen.Organization) (err error) {
	defer derrors.Wrap(&err, "p.Forget(%q)", org.ID)

	f, _ := p.detach(org.ID)
	f.dirMu.Lock()
	defer f.dirMu.Unlock()
	// Closed first: the server writes its state by path until then.
	p.closeEvicted(org.ID, f)
	return os.RemoveAll(p.stateDir(org))
}

// stateDir is org's tsnet.Server state directory.
func (p *Pool) stateDir(org sqlcgen.Organization) string {
	return filepath.Join(p.dataDir, org.DataDir, "funnel-tsnet")
}

// tsnetLogf adapts a tsnet.Server's Logf to the app's structured logger.
func tsnetLogf(logger *slog.Logger, subdomain string) func(format string, args ...any) {
	return func(format string, args ...any) {
		logger.Debug("tsnet", "subdomain", subdomain, "msg", fmt.Sprintf(format, args...))
	}
}

// ParseHost splits a funnel request's Host header into (label, subdomain, ok),
// given base. ok is false if host isn't shaped like a funnel hostname at all.
func ParseHost(host, base string) (label, subdomain string, ok bool) {
	host = strings.ToLower(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	sub, ok := strings.CutSuffix(host, "."+base)
	// Deeper names, e.g. machine MagicDNS names, aren't funnels.
	if !ok || sub == "" || strings.Contains(sub, ".") {
		return "", "", false
	}
	label, subdomain, ok = strings.Cut(sub, "-")
	if !ok || label == "" || subdomain == "" {
		return "", "", false
	}
	return label, subdomain, true
}

// ServeHTTP handles a single funnel request: r.Host is expected to already
// have been matched by ParseHost by the caller (see server/routes.go).
func (p *Pool) ServeHTTP(w http.ResponseWriter, r *http.Request, label, subdomain string) {
	ctx := r.Context()

	row, err := p.queries.GetFunnelRouteBySubdomainAndLabel(ctx, sqlcgen.GetFunnelRouteBySubdomainAndLabelParams{
		Subdomain: subdomain,
		Label:     label,
	})
	if errors.Is(err, sql.ErrNoRows) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		p.logger.Error("funnel: look up route", "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	route, org := row.FunnelRoute, row.Organization
	lim := p.limitsFor(org.ID)
	if !lim.rate.Allow() {
		w.Header().Set("Retry-After", "1")
		p.writeErrorPage(w, http.StatusTooManyRequests, msgTooManyRequests)
		return
	}
	select {
	case lim.inFlight <- struct{}{}:
		defer func() { <-lim.inFlight }()
	default:
		w.Header().Set("Retry-After", "1")
		p.writeErrorPage(w, http.StatusTooManyRequests, msgTooManyRequests)
		return
	}

	if r.ContentLength > p.cfg.MaxBodyBytes {
		p.writeErrorPage(w, http.StatusRequestEntityTooLarge, msgBodyTooLarge)
		return
	}
	if r.Body != nil {
		r.Body = http.MaxBytesReader(w, r.Body, p.cfg.MaxBodyBytes)
	}

	// A sleeping org has no online machines, so its funnel target is offline
	// too. Waking it would only let anyone keep orgs awake.
	client, err := p.orgs.Client(org.ID)
	if err != nil {
		p.writeErrorPage(w, http.StatusServiceUnavailable, msgOffline)
		return
	}

	tun, err := p.getOrCreateServer(ctx, org, client)
	if err != nil {
		p.logger.Error("funnel: start tsnet server", "subdomain", subdomain, "error", err)
		http.Error(w, "internal server error", http.StatusInternalServerError)
		return
	}

	targetIP, err := tun.peerIP(ctx, route.TargetNodeID)
	if err != nil {
		p.logger.Warn("funnel: target node unreachable", "subdomain", subdomain, "target_node_id", route.TargetNodeID, "error", err)
		p.writeErrorPage(w, http.StatusBadGateway, msgUnreachable)
		return
	}

	targetAddr := net.JoinHostPort(targetIP, strconv.FormatInt(route.TargetPort, 10))
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = targetAddr
			// Preserve the public-facing Host header rather than
			// overwriting it with targetAddr -- matches how Caddy's own
			// reverse_proxy already behaves, and how a
			// target app listening on a fixed port has no reason to
			// expect anything else.
			pr.Out.Host = pr.In.Host
			removeTailscaleHeaders(pr.Out.Header)
		},
		Transport: tun.transport,
		// Same as the default ErrorHandler, except it uses our logger.
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
				p.writeErrorPage(w, http.StatusRequestEntityTooLarge, msgBodyTooLarge)
				return
			}
			p.logger.Warn("funnel: proxy to target failed", "subdomain", subdomain, "label", label, "target", targetAddr, "error", err)
			p.writeErrorPage(w, http.StatusBadGateway, msgUnreachable)
		},
	}
	proxy.ServeHTTP(w, r)
}

// removeTailscaleHeaders deletes the headers tailscale serve identifies tailnet
// users with. Apps trust them, but a funnel's visitors could send anything.
func removeTailscaleHeaders(h http.Header) {
	for name := range h {
		// CGI-style apps can't tell "_" from "-".
		if strings.HasPrefix(strings.ToLower(strings.ReplaceAll(name, "_", "-")), "tailscale-") {
			delete(h, name)
		}
	}
}

// funnelDialTimeout limits connecting to a funnel's target machine.
// Without it the Dial hangs forever.
const funnelDialTimeout = 10 * time.Second

// waitForDERP polls lc.Status until the tsnet node has a relay (DERP
// region) assigned, which means it can route packets to peers. It returns
// when relay is set, when ctx is done, or after timeout, whichever is first.
func waitForDERP(ctx context.Context, srv *tsnet.Server, timeout time.Duration) error {
	lc, err := srv.LocalClient()
	if err != nil {
		return fmt.Errorf("get local client: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	for {
		st, err := lc.Status(ctx)
		if err == nil && st.Self != nil && st.Self.Relay != "" {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// peerIP returns the Tailscale IP of the peer with headscale node ID
// nodeID, from the tsnet node's netmap, so requests don't query headscale.
func (t *tunnel) peerIP(ctx context.Context, nodeID string) (string, error) {
	st, err := t.status(ctx)
	if err != nil {
		return "", err
	}
	return peerIP(st, nodeID)
}

// peerIP prefers IPv4. headscale's StableNodeID is the decimal node ID.
func peerIP(st *ipnstate.Status, nodeID string) (string, error) {
	for _, ps := range st.Peer {
		if ps.ID != tailcfg.StableNodeID(nodeID) {
			continue
		}
		for _, ip := range ps.TailscaleIPs {
			if ip.Is4() {
				return ip.String(), nil
			}
		}
		if len(ps.TailscaleIPs) > 0 {
			return ps.TailscaleIPs[0].String(), nil
		}
		return "", fmt.Errorf("node %q has no IP addresses", nodeID)
	}
	return "", fmt.Errorf("node %q not in netmap", nodeID)
}

// funnelUpTimeout is how long a tsnet.Server may take to register and
// reach the Running state.
const funnelUpTimeout = 45 * time.Second

// revokeKeyTimeout limits waiting for a headscale that may have stopped.
const revokeKeyTimeout = 5 * time.Second

// EnsureServer starts or reuses the already-cached tsnet.Server for org.
func (p *Pool) EnsureServer(ctx context.Context, org sqlcgen.Organization, client *hscl.Client) error {
	_, err := p.getOrCreateServer(ctx, org, client)
	return err
}

// getOrCreateServer returns the cached tunnel for org,
// starting (and registering, via a freshly minted pre-auth key) one on
// first use.
func (p *Pool) getOrCreateServer(ctx context.Context, org sqlcgen.Organization, client *hscl.Client) (_ *tunnel, err error) {
	defer derrors.Wrap(&err, "p.getOrCreateServer(%q)", org.ID)

	p.mu.Lock()
	tun := p.funnel(org.ID).tun
	p.mu.Unlock()
	if tun != nil {
		return tun, nil
	}
	v, err, _ := p.starts.Do(org.ID, func() (any, error) {
		// Others wait for this start too, so it outlives the request.
		return p.createServer(context.WithoutCancel(ctx), org, client)
	})
	if err != nil {
		return nil, err
	}
	return v.(*tunnel), nil
}

// createServer starts org's server and caches it, unless it's cached already.
// It fails if org's headscale stops meanwhile.
func (p *Pool) createServer(ctx context.Context, org sqlcgen.Organization, client *hscl.Client) (*tunnel, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()

	p.mu.Lock()
	f := p.funnel(org.ID)
	p.mu.Unlock()
	f.dirMu.Lock()
	defer f.dirMu.Unlock()

	p.mu.Lock()
	if tun := f.tun; tun != nil {
		p.mu.Unlock()
		return tun, nil
	}
	f.cancelStart = cancel
	p.mu.Unlock()
	p.closeEvicted(org.ID, f)

	srv, err := p.startServer(ctx, org, client)

	p.mu.Lock()
	f.cancelStart = nil
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		f.tun = newTunnel(srv)
	}
	tun := f.tun
	p.mu.Unlock()
	if err != nil {
		if srv != nil {
			_ = srv.Close()
		}
		return nil, err
	}
	return tun, nil
}

// startServer starts a tsnet.Server for org and waits until it can reach the
// tailnet.
func (p *Pool) startServer(ctx context.Context, org sqlcgen.Organization, client *hscl.Client) (*tsnet.Server, error) {
	upCtx, cancel := context.WithTimeout(ctx, p.upTimeout)
	defer cancel()

	authKey, err := ensureFunnelAuthKey(upCtx, client)
	if err != nil {
		return nil, fmt.Errorf("mint pre-auth key: %w", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), revokeKeyTimeout)
		defer cancel()
		if err := client.RevokePreAuthKey(ctx, authKey.ID); err != nil {
			p.logger.Warn("funnel: revoke pre-auth key", "subdomain", org.Subdomain, "error", err)
		}
	}()

	controlURL, err := p.controlURL(org.ID)
	if err != nil {
		return nil, fmt.Errorf("resolve control URL: %w", err)
	}

	srv := &tsnet.Server{
		Dir:        p.stateDir(org),
		Hostname:   agentHostname,
		AuthKey:    authKey.Key,
		ControlURL: controlURL,
		Logf:       tsnetLogf(p.logger, org.Subdomain),
		UserLogf:   tsnetLogf(p.logger, org.Subdomain),
	}
	st, err := srv.Up(upCtx)
	if err != nil {
		_ = srv.Close()
		if errors.Is(upCtx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("tsnet server up: timed out after %s: %w", p.upTimeout, err)
		}
		return nil, fmt.Errorf("tsnet server up: %w", err)
	}

	if err := prepareFunnelNode(upCtx, client, org.Subdomain, string(st.Self.ID)); err != nil {
		p.logger.Warn("funnel: prepare funnel machine", "subdomain", org.Subdomain, "error", err)
	}

	// Wait for DERP to be established before declaring the server
	// ready. srv.Up only waits for the control-plane connection, not
	// for DERP relay probing to complete; a custom DERP region that
	// is temporarily down can delay convergence by its probe timeout.
	if err := waitForDERP(ctx, srv, p.upTimeout); err != nil {
		p.logger.Warn("funnel: DERP not ready after wait; first dials may fail", "subdomain", org.Subdomain, "error", err)
	}
	return srv, nil
}

// agentHostname is the hostname given to each org's funnel/agent tsnet
// node. It's a plain constant (no subdomain suffix) since each org has its
// own isolated headscale tailnet.
// Careful if renaming this. The state associated with the node is preserved on
// disk and persists after a rename.
const agentHostname = "ownscale-agent"

// prepareFunnelNode deletes subdomain's funnel machines other than
// selfID, then names selfID after the funnel again and stops its key from
// expiring. Those machines are left behind when a funnel server lost its
// state, e.g. after restoring an org from backup, and nothing can reconnect
// as them.
func prepareFunnelNode(ctx context.Context, client *hscl.Client, subdomain, selfID string) (err error) {
	defer derrors.Wrap(&err, "prepareFunnelNode(%q, %q)", subdomain, selfID)

	nodes, err := client.ListNodes(ctx)
	if err != nil {
		return err
	}
	name := agentHostname
	var errs []error
	var self *hscl.Node
	nameTaken := false
	for _, n := range nodes {
		switch {
		case n.ID == selfID:
			self = &n
		case IsAgentUser(n.User):
			errs = append(errs, client.DeleteNode(ctx, n.ID))
		case n.GivenName == name:
			nameTaken = true // by a member's machine
		}
	}
	// Nobody can sign in again on the funnel machine.
	if self != nil && self.Expiry != nil {
		errs = append(errs, client.DisableNodeExpiry(ctx, selfID))
	}
	// Renamed last: a deleted machine may have held the name.
	if self != nil && self.GivenName != name && !nameTaken {
		errs = append(errs, client.RenameNode(ctx, selfID, name))
	}
	return errors.Join(errs...)
}

// funnelAuthKeyValidity only needs to outlast srv.Up; the key is deleted right after.
const funnelAuthKeyValidity = 5 * time.Minute

func ensureFunnelAuthKey(ctx context.Context, client *hscl.Client) (hscl.PreAuthKey, error) {
	// TODO: This listing might be inefficient.
	users, err := client.ListUsers(ctx)
	if err != nil {
		return hscl.PreAuthKey{}, err
	}
	var userID string
	for _, u := range users {
		if IsAgentUser(&u) {
			userID = u.ID
			break
		}
	}
	if userID == "" {
		created, err := client.CreateUser(ctx, hscl.CreateUserParams{Name: AgentHeadscaleUserName})
		if err != nil {
			return hscl.PreAuthKey{}, err
		}
		userID = created.ID
	}

	return client.CreatePreAuthKey(ctx, hscl.CreatePreAuthKeyParams{
		UserID:     userID,
		Expiration: time.Now().Add(funnelAuthKeyValidity),
	})
}

// orgLimits are an org's funnel limits, so one org's funnel can't exhaust
// ownscale.
type orgLimits struct {
	rate     *rate.Limiter
	inFlight chan struct{}
}

// limitsFor returns orgID's limits. Only called for existing routes, so
// the map is bounded by the number of orgs.
func (p *Pool) limitsFor(orgID string) *orgLimits {
	p.mu.Lock()
	defer p.mu.Unlock()
	lim, ok := p.limits[orgID]
	if !ok {
		lim = &orgLimits{
			rate:     rate.NewLimiter(rate.Limit(p.cfg.RatePerSecond), p.cfg.RateBurst),
			inFlight: make(chan struct{}, p.cfg.MaxConcurrent),
		}
		p.limits[orgID] = lim
	}
	return lim
}

// Messages shown to funnel visitors on error pages.
const (
	msgTooManyRequests = "This site is receiving too many requests. Try again in a moment."
	msgBodyTooLarge    = "The request body is too large."
	msgOffline         = "The machine serving this site is offline. Try again later."
	msgUnreachable     = "The machine serving this site can't be reached right now. Try again later."
)

// writeErrorPage responds with a small HTML page, since funnel visitors are
// usually people with a browser.
func (p *Pool) writeErrorPage(w http.ResponseWriter, status int, message string) {
	errorpage.Write(w, status, errorpage.Page{
		Title:    fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Message:  message,
		Note:     "If you own this funnel, see the",
		LinkText: "funnel docs",
		LinkURL:  p.docsURL,
	})
}
