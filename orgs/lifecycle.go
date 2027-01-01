package orgs

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/utils"
)

const (
	// maxBindAttempts bounds how often a start retries on a fresh port
	// when another process took the port before headscale listened on it.
	maxBindAttempts = 3

	// idleTimeout is how long an organization's headscale runs unused
	// before RunSleeper stops it. Waking takes ~100ms, so it can be short,
	// but it must exceed headscale's 120s ephemeral node timeout, or
	// disconnected ephemeral nodes are kept until a long enough wake.
	idleTimeout = 5 * time.Minute
	// sweepInterval is how often RunSleeper looks for idle organizations.
	sweepInterval = time.Minute
	// sleepTimeout bounds waiting for a headscale instance to stop.
	sleepTimeout = 30 * time.Second
	// startTimeout bounds starting a headscale instance.
	startTimeout = 30 * time.Second
)

// runtime returns orgID's state, creating it if needed.
func (s *Service) runtime(orgID string) *orgRuntime {
	if rt, ok := s.orgs.Load(orgID); ok {
		return rt
	}
	rt, _ := s.orgs.LoadOrStore(orgID, new(orgRuntime))
	return rt
}

// lockOrg takes the orgLock of organization orgID and returns its current row,
// as callers may have loaded theirs before a rename. It returns sql.ErrNoRows
// if the organization was deleted.
func (s *Service) lockOrg(ctx context.Context, orgID string) (_ sqlcgen.Organization, unlock func(), err error) {
	rt := s.runtime(orgID)
	rt.mu.Lock()
	org, err := s.queries.GetOrganization(ctx, orgID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s.orgs.Delete(orgID) // IDs aren't reused
		}
		rt.mu.Unlock()
		return sqlcgen.Organization{}, nil, err
	}
	return org, rt.mu.Unlock, nil
}

// orgRuntime is the in-memory state of an organization and its headscale.
// Fields other than mu are written with mu held, except restarts, conns and
// lastActivity, and can be read without it.
type orgRuntime struct {
	// mu is the orgLock. It serializes headscale start/stop/restart/sleep and
	// policy changes of the organization.
	mu sync.Mutex
	// restarts counts the restarts in flight, including those still waiting
	// on mu; a counter as two settings saves can overlap.
	restarts atomic.Int32
	// startFailed is when headscale last failed to start, nil if it started
	// since, so device traffic can't retry a broken org on every request.
	startFailed atomic.Pointer[time.Time]
	// port is headscale's loopback port, reused across restarts. It's 0
	// before the first start.
	port atomic.Int32
	// inst is nil while headscale doesn't run.
	inst atomic.Pointer[instance]

	// conns tracks the connections DialOrg handed out, so a restart can
	// close them: headscale hijacks its device connections, so stopping the
	// server leaves them attached to the stopped instance instead of
	// letting the devices reconnect to the new one.
	conns utils.Map[net.Conn, struct{}]

	// lastActivity is when the org was last used, in Unix nanoseconds.
	lastActivity atomic.Int64
}

// touch records that the org is being used now.
func (rt *orgRuntime) touch() {
	rt.lastActivity.Store(time.Now().UnixNano())
}

// idle reports whether the org has no open connections and wasn't used
// for d before now.
func (rt *orgRuntime) idle(now time.Time, d time.Duration) bool {
	for range rt.conns.Range {
		return false
	}
	return now.Sub(time.Unix(0, rt.lastActivity.Load())) >= d
}

// track registers conn for closing on restart, until it's closed.
func (rt *orgRuntime) track(conn net.Conn) net.Conn {
	rt.touch()
	tc := &trackedConn{Conn: conn}
	tc.untrack = func() {
		rt.conns.Delete(tc)
		rt.touch()
	}
	rt.conns.Store(tc, struct{}{})
	return tc
}

// closeConns closes every tracked connection.
func (rt *orgRuntime) closeConns() {
	for c := range rt.conns.Range {
		c.Close()
	}
}

// instance is a running headscale server and the means to stop it.
type instance struct {
	app    *hscontrol.Headscale
	client *hscl.Client
	cancel context.CancelFunc
	// exited is closed once app.Serve has returned err.
	exited chan struct{}
	err    error
	// derp are the DERP settings the instance's current map was built from.
	derp atomic.Pointer[DERPSettings]
	// policyStale is whether the latest policy couldn't be applied.
	policyStale atomic.Bool
}

// running returns orgID's running headscale instance. An instance
// whose Serve returned isn't running.
func (s *Service) running(orgID string) (*instance, bool) {
	rt, ok := s.orgs.Load(orgID)
	if !ok {
		return nil, false
	}
	inst := rt.inst.Load()
	if inst == nil {
		return nil, false
	}
	select {
	case <-inst.exited:
		return nil, false
	default:
		return inst, true
	}
}

// Organization statuses, as reported by Service.Status.
const (
	// StatusActive means the organization's headscale is serving.
	StatusActive = "active"
	// StatusUpdatePending means headscale is restarting to apply config.
	StatusUpdatePending = "update_pending"
	// StatusSleeping means its headscale isn't running because it went
	// unused or this process just started: it starts on next use.
	StatusSleeping = "sleeping"
	// StatusUnavailable means its headscale failed to start, stopped, or
	// lost its database.
	StatusUnavailable = "unavailable"
)

// Status reports the state of org's headscale instance: one of
// StatusUpdatePending, StatusActive, StatusSleeping or StatusUnavailable.
func (s *Service) Status(org sqlcgen.Organization) string {
	rt, known := s.orgs.Load(org.ID)
	if known && rt.restarts.Load() > 0 {
		return StatusUpdatePending
	}
	if _, ok := s.running(org.ID); ok {
		return StatusActive
	}
	if !s.hasDatabase(org) {
		return StatusUnavailable
	}
	// Sleeping clears the instance; one left behind exited on its own.
	if known && (rt.startFailed.Load() != nil || rt.inst.Load() != nil) {
		return StatusUnavailable
	}
	return StatusSleeping
}

// touch records that orgID is being used now.
func (s *Service) touch(orgID string) {
	if rt, ok := s.orgs.Load(orgID); ok {
		rt.touch()
	}
}

// Client returns a client for orgID's running headscale instance.
func (s *Service) Client(orgID string) (*hscl.Client, error) {
	inst, ok := s.running(orgID)
	if !ok {
		return nil, ErrNotRunning
	}
	s.touch(orgID)
	return inst.client, nil
}

// startRetryDelay is how long Ensure fails fast after it failed to start
// an organization.
const startRetryDelay = 30 * time.Second

// Ensure returns a client for orgID's headscale instance, starting it
// first if it isn't running. For startRetryDelay after a failed start it
// returns ErrNotRunning without trying again. An unknown organization gets
// ErrUnknownOrg, and one whose database is missing ErrDatabaseMissing.
func (s *Service) Ensure(ctx context.Context, orgID string) (_ *hscl.Client, err error) {
	defer derrors.Wrap(&err, "s.Ensure(%q)", orgID)

	if inst, ok := s.running(orgID); ok {
		s.touch(orgID)
		return inst.client, nil
	}
	if err := s.AllowClient(ctx, orgID); err != nil {
		return nil, err
	}
	// A canceled request must not abort a start other callers wait on.
	ctx = context.WithoutCancel(ctx)
	org, unlock, err := s.lockOrg(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUnknownOrg
	}
	if err != nil {
		return nil, err
	}
	defer unlock()
	return s.ensureLocked(ctx, org)
}

// ensureLocked is Ensure for callers that hold org's orgLock.
func (s *Service) ensureLocked(ctx context.Context, org sqlcgen.Organization) (*hscl.Client, error) {
	// Another caller may have started it while this one waited.
	if inst, ok := s.running(org.ID); ok {
		s.touch(org.ID)
		return inst.client, nil
	}
	if failed := s.runtime(org.ID).startFailed.Load(); failed != nil && time.Since(*failed) < startRetryDelay {
		return nil, ErrNotRunning
	}

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), startTimeout)
	defer cancel()
	if err := s.wakeLocked(ctx, org); err != nil {
		return nil, err
	}
	s.logger.Info("woke organization", "subdomain", org.Subdomain, "duration", time.Since(start))
	inst, ok := s.running(org.ID)
	if !ok {
		return nil, ErrNotRunning // createFn built no instance (tests)
	}
	return inst.client, nil
}

// DialOrg connects to orgID's headscale instance, starting it first
// (see Ensure) if it isn't running. The connection is closed when the
// instance is restarted or put to sleep.
func (s *Service) DialOrg(ctx context.Context, orgID string) (net.Conn, error) {
	if _, ok := s.running(orgID); !ok {
		if _, err := s.Ensure(ctx, orgID); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNotRunning, err)
		}
	}
	rt, ok := s.orgs.Load(orgID)
	if !ok || rt.port.Load() == 0 {
		return nil, ErrNotRunning
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", fmt.Sprintf("127.0.0.1:%d", rt.port.Load()))
	if err != nil {
		return nil, err
	}
	return rt.track(conn), nil
}

// trackedConn removes itself from its orgRuntime's tracking when closed.
type trackedConn struct {
	net.Conn
	untrack func()
	once    sync.Once
}

func (c *trackedConn) Close() error {
	c.once.Do(c.untrack)
	return c.Conn.Close()
}

// LookupPort returns the TCP port assigned to orgID's headscale
// instance, or false if none is running.
func (s *Service) LookupPort(orgID string) (int, bool) {
	rt, ok := s.orgs.Load(orgID)
	if !ok || rt.port.Load() == 0 {
		return 0, false
	}
	return int(rt.port.Load()), true
}

// startLocked creates and launches an hscontrol.Headscale instance for
// org. It listens on a loopback port
// picked by the kernel, reused across restarts of the instance within this
// process; if another process took that port, it retries on a new one.
// Callers hold org's orgLock, so an org's own instances start one at
// a time; different orgs start concurrently.
//
// It returns once the instance serves, or with the reason it doesn't.
func (s *Service) startLocked(ctx context.Context, org sqlcgen.Organization, hsCfg *HeadscaleConfig) error {
	if s.closed.Load() {
		return errClosed
	}
	if err := s.ensureNoiseKey(ctx, org); err != nil {
		return err
	}
	rt := s.runtime(org.ID)
	port := int(rt.port.Load())
	for attempt := 1; ; attempt++ {
		if port == 0 {
			var err error
			if port, err = freeLoopbackPort(); err != nil {
				return err
			}
		}
		inst, err := s.launch(ctx, org, port, hsCfg)
		if _, ok := errors.AsType[*types.ListenerBindError](err); ok && attempt < maxBindAttempts {
			s.logger.Warn("headscale port taken, retrying on another", "subdomain", org.Subdomain, "port", port, "error", err)
			port = 0
			continue
		}
		if err != nil {
			return err
		}
		rt.port.Store(int32(port))
		if inst != nil {
			rt.inst.Store(inst)
		}
		rt.touch()
		// headscale created its database by now.
		if err := s.backups.Add(DBFile(org.DataDir)); err != nil {
			s.logger.Error("back up organization database", "subdomain", org.Subdomain, "error", err)
		}
		return nil
	}
}

// launch creates org's headscale on port and serves it. It
// returns once the instance serves on port; otherwise it stops the instance
// and returns why, e.g. a *types.ListenerBindError when port is taken. A
// nil instance means createFn built none (tests).
func (s *Service) launch(ctx context.Context, org sqlcgen.Organization, port int, hsCfg *HeadscaleConfig) (*instance, error) {
	derpSettings := hsCfg.derpSettings()
	derpMap, err := s.derpMapFor(ctx, derpSettings)
	if err != nil {
		return nil, err
	}
	app, err := s.createFn(ctx, headscaleParams{
		orgID:      org.ID,
		dataDir:    s.cfg.DataDir,
		orgDir:     org.DataDir,
		subdomain:  org.Subdomain,
		baseDomain: s.cfg.BaseDomain,
		port:       port,
		hsCfg:      hsCfg,
		derpMap:    derpMap,
		certs:      s.certs,
		fast:       s.cfg.FastOrgs,
	})
	if err != nil {
		return nil, fmt.Errorf("create headscale instance for %q: %w", org.Subdomain, err)
	}
	if app == nil {
		return nil, nil
	}

	// Applied before Serve, so that no machine gets an outdated policy.
	policyErr := s.launchPolicy(ctx, app, org.ID)
	if policyErr != nil {
		s.logger.Error("apply access control policy", "subdomain", org.Subdomain, "error", policyErr)
	}

	serveCtx, cancel := context.WithCancel(context.Background())
	inst := &instance{
		app:    app,
		client: hscl.NewUnix(SocketPath(s.cfg.DataDir, org.DataDir)),
		cancel: cancel,
		exited: make(chan struct{}),
	}
	inst.derp.Store(&derpSettings)
	inst.policyStale.Store(policyErr != nil)
	go func() {
		defer close(inst.exited)
		inst.err = app.Serve(serveCtx)
		if inst.err != nil && !errors.Is(inst.err, context.Canceled) {
			s.logger.Error("headscale stopped", "subdomain", org.Subdomain, "error", inst.err)
		}
	}()
	if err := waitServing(ctx, inst, port); err != nil {
		inst.cancel()
		<-inst.exited
		return nil, err
	}
	return inst, nil
}

// waitServing blocks until inst serves on port. It checks that headscale's
// /key answers with inst's own Noise key, as the port may be held by
// another process. It fails if inst's Serve exits or ctx is done first.
func waitServing(ctx context.Context, inst *instance, port int) error {
	url := fmt.Sprintf("http://127.0.0.1:%d/key?v=%d", port, tailcfg.CurrentCapabilityVersion)
	want := inst.app.NoisePublicKey()
	client := &http.Client{
		Timeout:   time.Second,
		Transport: &http.Transport{DisableKeepAlives: true},
	}
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	for {
		if servesKey(ctx, client, url, want) {
			return nil
		}
		select {
		case <-t.C:
		case <-inst.exited:
			if inst.err == nil {
				return errors.New("headscale exited")
			}
			return fmt.Errorf("headscale exited: %w", inst.err)
		case <-ctx.Done():
			return fmt.Errorf("waiting for headscale to serve: %w", ctx.Err())
		}
	}
}

// servesKey reports whether url answers with Noise public key want.
func servesKey(ctx context.Context, client *http.Client, url string, want key.MachinePublic) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var body tailcfg.OverTLSPublicKeyResponse
	return json.NewDecoder(resp.Body).Decode(&body) == nil && body.PublicKey == want
}

// freeLoopbackPort returns a TCP port the kernel reports free on 127.0.0.1.
func freeLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// countRestart makes Status report orgID as restarting until done is
// called.
func (s *Service) countRestart(orgID string) (done func()) {
	rt := s.runtime(orgID)
	rt.restarts.Add(1)
	return func() { rt.restarts.Add(-1) }
}

// restartLocked is OrgService.Restart for callers that hold org's orgLock.
func (s *Service) restartLocked(ctx context.Context, org sqlcgen.Organization) error {
	err := s.wakeLocked(ctx, org)
	if errors.Is(err, ErrDatabaseMissing) {
		return nil // the stored config applies once it's restored
	}
	return err
}

// wakeLocked starts org's headscale from its stored config, stopping the
// running instance first, if any. It returns ErrDatabaseMissing rather than
// create a database, and ErrAtCapacity if there's no room. Failed starts are
// recorded for Ensure and Status. Callers hold org's orgLock.
func (s *Service) wakeLocked(ctx context.Context, org sqlcgen.Organization) error {
	hsCfg, err := s.loadConfig(ctx, org)
	if err != nil {
		return err
	}
	if !s.hasDatabase(org) {
		return ErrDatabaseMissing
	}
	// A running org keeps its slot; starting a sleeping one needs one.
	if _, ok := s.running(org.ID); !ok {
		if err := s.admit(ctx, org); err != nil {
			return err
		}
	}
	rt := s.runtime(org.ID)
	if err := stopLocked(ctx, rt); err != nil {
		return err
	}
	if err := s.startLocked(ctx, org, hsCfg); err != nil {
		now := time.Now()
		rt.startFailed.Store(&now)
		return err
	}
	rt.startFailed.Store(nil)
	return nil
}

// CheckStart starts orgID's headscale from the stored config, as Ensure
// would but without OIDC, and stops it again. osa runs it on a copy of the
// data, so an upgrade's new version can prove every organization still
// starts before the old one stops.
func (s *Service) CheckStart(ctx context.Context, orgID string) (err error) {
	defer derrors.Wrap(&err, "s.CheckStart(%q)", orgID)

	org, unlock, err := s.lockOrg(ctx, orgID)
	if err != nil {
		return err
	}
	defer unlock()
	hsCfg, err := s.loadConfig(ctx, org)
	if err != nil {
		return err
	}
	if !s.hasDatabase(org) {
		return ErrDatabaseMissing
	}
	// The issuer is ownscale's own server, which may be stopped, e.g. when
	// rolling back a release that didn't start.
	hsCfg.OIDC.Issuer = ""
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	if err := s.startLocked(ctx, org, hsCfg); err != nil {
		return err
	}
	return stopLocked(ctx, s.runtime(org.ID))
}

// WithClient calls f with a client for orgID's headscale, starting it first if
// it sleeps. Until f returns, the organization can't be renamed, deleted,
// restarted or put to sleep, so f must not do any of that itself.
func (s *Service) WithClient(ctx context.Context, orgID string, f func(*hscl.Client) error) (err error) {
	defer derrors.Wrap(&err, "s.WithClient(%q)", orgID)

	org, unlock, err := s.lockOrg(ctx, orgID)
	if err != nil {
		return err
	}
	defer unlock()
	if _, ok := s.running(org.ID); !ok {
		if err := s.AllowClient(ctx, org.ID); err != nil {
			return err
		}
	}
	client, err := s.ensureLocked(ctx, org)
	if err != nil {
		return err
	}
	return f(client)
}

// stopLocked stops rt's headscale instance, if any, and closes its
// connections. Callers hold the org's orgLock.
func stopLocked(ctx context.Context, rt *orgRuntime) error {
	// Cleared only once stopped, so a timed-out stop is retried by the next
	// stop instead of leaving it running unreferenced.
	if inst := rt.inst.Load(); inst != nil {
		// Open connections would hold up headscale's HTTP shutdown.
		rt.closeConns()
		inst.cancel()
		select {
		case <-inst.exited:
		case <-ctx.Done():
			return fmt.Errorf("waiting for headscale to stop: %w", ctx.Err())
		}
		rt.inst.Store(nil)
	}
	rt.closeConns()
	return nil
}

// sleepLocked stops orgID's headscale, keeping its port for when it's
// woken. Callers hold orgID's orgLock.
func (s *Service) sleepLocked(ctx context.Context, orgID string) error {
	if err := stopLocked(ctx, s.runtime(orgID)); err != nil {
		return err
	}
	// Even if it wasn't running: a failed restart leaves its funnel behind.
	if s.onSleep != nil {
		s.onSleep(orgID)
	}
	return nil
}

// admit makes room within config.Config.MaxAwakeOrgs for starting
// org's headscale, which isn't running. At the limit it puts the least
// recently used org without connections to sleep, or returns ErrAtCapacity
// if there's none. It's not synchronized: concurrent wakes may briefly go
// over the limit.
func (s *Service) admit(ctx context.Context, org sqlcgen.Organization) error {
	if s.cfg.MaxAwakeOrgs <= 0 {
		return nil
	}
	for s.awake() >= s.cfg.MaxAwakeOrgs {
		if !s.evictIdlest(ctx, org.ID) {
			s.logger.Warn("too many organizations awake", "subdomain", org.Subdomain, "max", s.cfg.MaxAwakeOrgs)
			return ErrAtCapacity
		}
	}
	return nil
}

// awake counts the running headscale instances.
func (s *Service) awake() int {
	n := 0
	for id := range s.orgs.Range {
		if _, ok := s.running(id); ok {
			n++
		}
	}
	return n
}

// evictIdlest puts the least recently used running org without connections,
// other than except, to sleep, and reports whether it did. Callers hold
// except's lock, so it only takes free locks of other orgs.
func (s *Service) evictIdlest(ctx context.Context, except string) bool {
	type candidate struct {
		id   string
		rt   *orgRuntime
		last int64
	}
	var cands []candidate
	for id, rt := range s.orgs.Range {
		if id != except && s.runsIdle(id, 0) {
			cands = append(cands, candidate{id, rt, rt.lastActivity.Load()})
		}
	}
	slices.SortFunc(cands, func(a, b candidate) int { return cmp.Compare(a.last, b.last) })
	for _, c := range cands {
		if !c.rt.mu.TryLock() {
			continue
		}
		if !s.runsIdle(c.id, 0) {
			c.rt.mu.Unlock()
			continue
		}
		sleepCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sleepTimeout)
		err := s.sleepLocked(sleepCtx, c.id)
		cancel()
		c.rt.mu.Unlock()
		if err != nil {
			s.logger.Warn("evict organization", "org_id", c.id, "error", err)
			continue
		}
		s.logger.Info("put organization to sleep to wake another", "org_id", c.id, "for", except)
		return true
	}
	return false
}

// Close stops every running headscale instance, closing their databases. It
// waits for those that are starting.
// Afterwards no instance starts again: starting one returns ErrNotRunning.
func (s *Service) Close(ctx context.Context) (err error) {
	defer derrors.Wrap(&err, "s.Close()")

	s.closed.Store(true)
	var errs []error
	// Starts that take their lock from here on see closed.
	for _, rt := range s.orgs.Range {
		rt.mu.Lock()
		errs = append(errs, stopLocked(ctx, rt))
		rt.mu.Unlock()
	}
	return errors.Join(errs...)
}

// RunSleeper puts organizations whose headscale went unused for
// idleTimeout to sleep, checking every sweepInterval until ctx is done. It
// also retries the policies that couldn't be applied.
func (s *Service) RunSleeper(ctx context.Context) {
	t := time.NewTicker(s.sweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.sleepIdle(ctx)
			s.retryPolicies(ctx)
		}
	}
}

// sleepIdle puts every running organization idle for idleTimeout to sleep.
func (s *Service) sleepIdle(ctx context.Context) {
	s.logger.Info("sweeping idle organizations")
	orgs, err := s.queries.ListOrganizations(ctx)
	if err != nil {
		s.logger.Warn("list organizations to sleep", "error", err)
		return
	}
	for _, org := range orgs {
		if !s.runsIdle(org.ID, s.idleTimeout) {
			continue
		}
		slept, err := s.sleepIfIdle(ctx, org.ID)
		if err != nil {
			s.logger.Warn("put idle organization to sleep", "subdomain", org.Subdomain, "error", err)
		} else if slept {
			s.logger.Info("put idle organization to sleep", "subdomain", org.Subdomain)
		}
	}
}

// runsIdle reports whether orgID's headscale runs without connections and
// went unused for d.
func (s *Service) runsIdle(orgID string, d time.Duration) bool {
	rt, ok := s.orgs.Load(orgID)
	if !ok || !rt.idle(time.Now(), d) {
		return false
	}
	_, ok = s.running(orgID)
	return ok
}

// sleepIfIdle puts orgID's headscale to sleep unless it was used while
// waiting for the orgLock, and reports whether it did.
func (s *Service) sleepIfIdle(ctx context.Context, orgID string) (bool, error) {
	rt := s.runtime(orgID)
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if !s.runsIdle(orgID, s.idleTimeout) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, sleepTimeout)
	defer cancel()
	if err := s.sleepLocked(ctx, orgID); err != nil {
		return false, err
	}
	return true, nil
}

// retryPolicies applies the policies that couldn't be applied when they changed.
func (s *Service) retryPolicies(ctx context.Context) {
	for id := range s.orgs.Range {
		inst, ok := s.running(id)
		if !ok || !inst.policyStale.Load() {
			continue
		}
		org, err := s.queries.GetOrganization(ctx, id)
		if err != nil {
			s.logger.Warn("get organization to apply its policy", "org_id", id, "error", err)
			continue
		}
		s.SyncPolicy(ctx, org)
	}
}
