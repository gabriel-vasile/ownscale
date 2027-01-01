// Package orgs provisions and manages organizations and their in-process
// headscale instances.
package orgs

import (
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/xid"
	"golang.org/x/crypto/bcrypt"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"

	"github.com/gabriel-vasile/ownscale/backup"
	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/utils"
)

const (
	maxSubdomainAttempts = 5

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

// Service provisions organizations and manages the lifecycle of every
// org's in-process hscontrol.Headscale instance.
type Service struct {
	queries *db.TxQueries
	cfg     *config.Config
	issuer  string
	logger  *slog.Logger
	backups *backup.Replicator

	// orgs holds the in-memory state of each subdomain. Use runtime or
	// lockSubdomain to get one that may not exist yet.
	orgs utils.Map[string, *orgRuntime]
	// derpMap is the last Tailscale DERP map RunDERPMapUpdater fetched.
	derpMap atomic.Pointer[tailcfg.DERPMap]
	// onSleep, if set, runs once an org's headscale was put to sleep.
	onSleep func(subdomain string)

	// idleTimeout and sweepInterval are overridden in tests.
	idleTimeout   time.Duration
	sweepInterval time.Duration

	// closed is set by Close, so no headscale (and its database) starts
	// while backups shut down.
	closed atomic.Bool

	// certs is nil when node certificates are disabled.
	certs *nodeCerts

	clients clientLimiter

	// createFn defaults to createHeadscale; override in tests to skip
	// real headscale startup.
	createFn func(ctx context.Context, p headscaleParams) (*hscontrol.Headscale, error)
}

// runtime returns subdomain's state, creating it if needed. States are never
// freed.
func (s *Service) runtime(subdomain string) *orgRuntime {
	if rt, ok := s.orgs.Load(subdomain); ok {
		return rt
	}
	rt, _ := s.orgs.LoadOrStore(subdomain, new(orgRuntime))
	return rt
}

// lockSubdomain takes subdomain's orgLock and returns its state. Callers unlock
// its mu.
func (s *Service) lockSubdomain(subdomain string) *orgRuntime {
	rt := s.runtime(subdomain)
	rt.mu.Lock()
	return rt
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

// NewService builds a Service that manages organizations under
// cfg.BaseDomain. Each organization's headscale database is added to
// backups once it exists; backups may be nil.
func NewService(queries *db.TxQueries, cfg *config.Config, issuer string,
	logger *slog.Logger, backups *backup.Replicator) (_ *Service, err error) {
	defer derrors.Wrap(&err, "orgs.NewService()")

	provider, err := cfg.DNS.ChallengeProvider()
	if err != nil {
		return nil, err
	}
	var certs *nodeCerts
	if provider != nil {
		certs = &nodeCerts{
			provider:           provider,
			providerName:       cfg.DNS.Provider,
			zone:               cfg.DNS.Zone,
			propagationTimeout: cfg.DNS.PropagationTimeout,
			queries:            queries,
			perOrgPerWeek:      cfg.DNS.CertsPerOrgPerWeek,
		}
	}
	return &Service{
		queries:       queries,
		cfg:           cfg,
		issuer:        issuer,
		logger:        logger,
		backups:       backups,
		certs:         certs,
		createFn:      createHeadscale,
		idleTimeout:   idleTimeout,
		sweepInterval: sweepInterval,
	}, nil
}

// CertsEnabled reports whether nodes can get HTTPS certificates, for
// organizations with MagicDNS on.
func (s *Service) CertsEnabled() bool { return s.certs != nil }

// CertsPerOrgPerWeek is how many new certificate names an organization
// may get per week; 0 means no limit.
func (s *Service) CertsPerOrgPerWeek() int { return s.cfg.DNS.CertsPerOrgPerWeek }

// tailnetDomain returns the MagicDNS domain of the organization with label.
// Funnel hostnames contain "-" and ValidateSubdomain rejects the label's
// shape, so it can't collide with other names under the content domain.
func (s *Service) tailnetDomain(label string) string {
	return label + "." + s.cfg.ContentDomain
}

// OnSleep sets f to run each time an organization's headscale is put to
// sleep. It must be set before the Service is used.
func (s *Service) OnSleep(f func(subdomain string)) {
	s.onSleep = f
}

// ForOrg instantiates an OrgService for the given organization.
func (s *Service) ForOrg(org sqlcgen.Organization) *OrgService {
	sub := org.Subdomain
	return &OrgService{
		queries:   s.queries,
		orgID:     org.ID,
		subdomain: sub,
		domain:    s.tailnetDomain(org.TailnetLabel),
		restart: func(ctx context.Context) error {
			return s.restart(ctx, org)
		},
		sleep: func(ctx context.Context) error {
			return s.sleep(ctx, org)
		},
		withClient: func(ctx context.Context, f func(*hscl.Client) error) error {
			return s.withClient(ctx, org.ID, f)
		},
		del: func(ctx context.Context) error {
			return s.deleteOrg(ctx, org)
		},
		rename: func(ctx context.Context, new string) error {
			return s.rename(ctx, org.ID, sub, new)
		},
		setDNS: func(ctx context.Context, dns DNSConfig) error {
			defer s.countRestart(sub)()
			return s.editConfig(ctx, org.ID, func(cfg *HeadscaleConfig) { cfg.DNS = dns }, s.restartLocked)
		},
		setDERP: func(ctx context.Context, d DERPSettings) error {
			return s.editConfig(ctx, org.ID, func(cfg *HeadscaleConfig) { cfg.DERP = &d },
				func(ctx context.Context, subdomain string) error {
					return s.pushDERPMapLocked(ctx, subdomain, &d)
				})
		},
	}
}

// running returns subdomain's running headscale instance. An instance
// whose Serve returned isn't running.
func (s *Service) running(subdomain string) (*instance, bool) {
	rt, ok := s.orgs.Load(subdomain)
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

// hasDatabase reports whether subdomain's headscale database exists, which
// its headscale created when it first started.
func (s *Service) hasDatabase(subdomain string) bool {
	_, err := os.Stat(sqlitePath(s.cfg.DataDir, subdomain))
	return err == nil
}

// Status reports the state of subdomain's headscale instance: one of
// StatusUpdatePending, StatusActive, StatusSleeping or StatusUnavailable.
func (s *Service) Status(subdomain string) string {
	rt, known := s.orgs.Load(subdomain)
	if known && rt.restarts.Load() > 0 {
		return StatusUpdatePending
	}
	if _, ok := s.running(subdomain); ok {
		return StatusActive
	}
	if !s.hasDatabase(subdomain) {
		return StatusUnavailable
	}
	// Sleeping clears the instance; one left behind exited on its own.
	if known && (rt.startFailed.Load() != nil || rt.inst.Load() != nil) {
		return StatusUnavailable
	}
	return StatusSleeping
}

// touch records that subdomain's org is being used now.
func (s *Service) touch(subdomain string) {
	if rt, ok := s.orgs.Load(subdomain); ok {
		rt.touch()
	}
}

// Client returns a client for subdomain's running headscale instance.
func (s *Service) Client(subdomain string) (*hscl.Client, error) {
	inst, ok := s.running(subdomain)
	if !ok {
		return nil, ErrNotRunning
	}
	s.touch(subdomain)
	return inst.client, nil
}

var (
	// ErrNotRunning is returned for an organization without a running
	// headscale instance.
	ErrNotRunning = errors.New("organization not running")
	// ErrDatabaseMissing is returned for an organization whose headscale
	// database is gone, e.g. lost and not restored with `osa restore`.
	// Starting a fresh one would give its headscale user IDs to other
	// people than the members linked to them.
	ErrDatabaseMissing = errors.New("organization's headscale database is missing")

	// ErrIdentityTaken is returned when giving a headscale user an OIDC
	// identity another headscale user already has.
	ErrIdentityTaken = errors.New("OIDC identity belongs to another headscale user")

	// ErrMaxOrgs is returned by Create when config.Config.MaxOrgs
	// organizations already exist.
	ErrMaxOrgs = errors.New("organization limit reached")

	// ErrAtCapacity is returned when starting an organization's headscale
	// would exceed config.Config.MaxAwakeOrgs and every awake one is in use.
	ErrAtCapacity = fmt.Errorf("%w: too many organizations awake", ErrNotRunning)

	// ErrUnknownOrg is returned for a subdomain no organization has.
	ErrUnknownOrg = fmt.Errorf("%w: no such organization", ErrNotRunning)

	errClosed = fmt.Errorf("%w: shutting down", ErrNotRunning)
)

// startRetryDelay is how long Ensure fails fast after it failed to start
// an organization.
const startRetryDelay = 30 * time.Second

// Ensure returns a client for subdomain's headscale instance, starting it
// first if it isn't running. For startRetryDelay after a failed start it
// returns ErrNotRunning without trying again. An unknown subdomain gets
// ErrUnknownOrg, and one whose database is missing ErrDatabaseMissing.
func (s *Service) Ensure(ctx context.Context, subdomain string) (_ *hscl.Client, err error) {
	defer derrors.Wrap(&err, "s.Ensure(%q)", subdomain)

	if inst, ok := s.running(subdomain); ok {
		s.touch(subdomain)
		return inst.client, nil
	}
	if err := s.AllowClient(ctx, subdomain); err != nil {
		return nil, err
	}
	defer s.lockSubdomain(subdomain).mu.Unlock()
	return s.ensureLocked(ctx, subdomain)
}

// ensureLocked is Ensure for callers that hold subdomain's orgLock.
func (s *Service) ensureLocked(ctx context.Context, subdomain string) (*hscl.Client, error) {
	// Another caller may have started it while this one waited.
	if inst, ok := s.running(subdomain); ok {
		s.touch(subdomain)
		return inst.client, nil
	}
	if failed := s.runtime(subdomain).startFailed.Load(); failed != nil && time.Since(*failed) < startRetryDelay {
		return nil, ErrNotRunning
	}

	start := time.Now()
	// A canceled request must not abort a start other callers wait on.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), startTimeout)
	defer cancel()
	if err := s.wakeLocked(ctx, subdomain); errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUnknownOrg
	} else if err != nil {
		return nil, err
	}
	s.logger.Info("woke organization", "subdomain", subdomain, "duration", time.Since(start))
	inst, ok := s.running(subdomain)
	if !ok {
		return nil, ErrNotRunning // createFn built no instance (tests)
	}
	return inst.client, nil
}

// withClient calls f with a client for organization orgID's headscale, starting
// it first if it isn't running. It holds the orgLock meanwhile: clients connect
// by subdomain, which a rename could give to another organization.
func (s *Service) withClient(ctx context.Context, orgID string, f func(*hscl.Client) error) error {
	org, unlock, err := s.lockOrg(ctx, orgID)
	if err != nil {
		return err
	}
	defer unlock()
	if _, ok := s.running(org.Subdomain); !ok {
		if err := s.AllowClient(ctx, org.Subdomain); err != nil {
			return err
		}
	}
	client, err := s.ensureLocked(ctx, org.Subdomain)
	if err != nil {
		return err
	}
	return f(client)
}

// loadConfig returns subdomain's organization and its stored headscale
// config.
func (s *Service) loadConfig(ctx context.Context, subdomain string) (sqlcgen.Organization, *HeadscaleConfig, error) {
	org, err := s.queries.GetOrganizationBySubdomain(ctx, subdomain)
	if err != nil {
		return sqlcgen.Organization{}, nil, err
	}
	cfgRow, err := s.queries.GetOrgConfig(ctx, sqlcgen.GetOrgConfigParams{
		OrganizationID: org.ID,
		Path:           HeadscaleConfigKey,
	})
	if err != nil {
		return sqlcgen.Organization{}, nil, err
	}
	hsCfg, err := parseHeadscaleConfig(cfgRow.Content)
	if err != nil {
		return sqlcgen.Organization{}, nil, err
	}
	hsCfg.DNS.BaseDomain = s.tailnetDomain(org.TailnetLabel)
	return org, hsCfg, nil
}

// DialOrg connects to subdomain's headscale instance, starting it first
// (see Ensure) if it isn't running. The connection is closed when the
// instance is restarted or put to sleep.
func (s *Service) DialOrg(ctx context.Context, subdomain string) (net.Conn, error) {
	if _, ok := s.running(subdomain); !ok {
		if _, err := s.Ensure(ctx, subdomain); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrNotRunning, err)
		}
	}
	rt, ok := s.orgs.Load(subdomain)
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

// SetOIDCIdentity gives subdomain's headscale user headscaleUserID the OIDC
// identity headscale derives from an ownscale login of the user subject,
// so that person's OIDC logins through headscale land on that user, as
// headscale only matches existing users by this identity. It returns
// ErrIdentityTaken if another headscale user already has the identity.
func (s *Service) SetOIDCIdentity(ctx context.Context, subdomain, headscaleUserID, subject string) (err error) {
	defer derrors.Wrap(&err, "s.SetOIDCIdentity(%q, %q)", subdomain, headscaleUserID)

	inst, ok := s.running(subdomain)
	if !ok {
		return ErrNotRunning
	}
	return s.setOIDCIdentity(inst.app, headscaleUserID, subject)
}

// Identifier returns the OIDC identity headscale gives a user that logs in
// as the ownscale user subject, as reported in hscl.User.ProviderID.
func (s *Service) Identifier(subject string) string {
	return (&types.OIDCClaims{Iss: s.issuer, Sub: subject}).Identifier()
}

func (s *Service) setOIDCIdentity(app *hscontrol.Headscale, headscaleUserID, subject string) error {
	uid, err := strconv.ParseUint(headscaleUserID, 10, 64)
	if err != nil {
		return err
	}
	state := app.GetState()
	identifier := s.Identifier(subject)
	if owner, err := state.GetUserByOIDCIdentifier(identifier); err == nil && owner != nil {
		if owner.ID == uint(uid) {
			return nil
		}
		return ErrIdentityTaken
	}

	_, c, err := state.UpdateUser(types.UserID(uid), func(u *types.User) error {
		u.ProviderIdentifier = sql.NullString{String: identifier, Valid: true}
		u.Provider = util.RegisterMethodOIDC
		return nil
	})
	if err != nil {
		return err
	}
	app.Change(c)
	return nil
}

// LookupPort returns the TCP port assigned to subdomain's headscale
// instance, or false if none is running.
func (s *Service) LookupPort(subdomain string) (int, bool) {
	rt, ok := s.orgs.Load(subdomain)
	if !ok || rt.port.Load() == 0 {
		return 0, false
	}
	return int(rt.port.Load()), true
}

// NextSubdomain returns an unused subdomain for a new organization. A
// fixed subdomain is only given to the user it's named after, through
// hint (their email's local part), so test identities land on their own
// organization regardless of sign-in order. Everyone else gets a random one.
func (s *Service) NextSubdomain(ctx context.Context, hint string) (_ string, err error) {
	defer derrors.Wrap(&err, "s.NextSubdomain(%q)", hint)

	if slices.Contains(s.cfg.FixedSubdomains, hint) {
		free, err := s.subdomainFree(ctx, hint)
		if err != nil {
			return "", err
		}
		if free {
			return hint, nil
		}
	}
	for range maxSubdomainAttempts {
		subdomain, err := randomAlphaNum(6)
		if err != nil {
			return "", err
		}
		if slices.Contains(s.cfg.FixedSubdomains, subdomain) || lookAlike(subdomain) != "" {
			continue
		}
		free, err := s.subdomainFree(ctx, subdomain)
		if err != nil {
			return "", err
		}
		if free {
			return subdomain, nil
		}
	}
	return "", errors.New("no unused subdomain found")
}

// subdomainFree reports whether no organization uses subdomain, nor left
// its files behind.
func (s *Service) subdomainFree(ctx context.Context, subdomain string) (bool, error) {
	if s.hasFiles(subdomain) {
		return false, nil
	}
	_, err := s.queries.GetOrganizationBySubdomain(ctx, subdomain)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	return false, err
}

// Create stores a new organization with the given subdomain and starts its
// headscale, which creates the headscale database. It's the only way an
// organization gets one (see ErrDatabaseMissing). If headscale doesn't
// start, the organization is deleted again.
func (s *Service) Create(ctx context.Context, subdomain string) (_ sqlcgen.Organization, err error) {
	defer derrors.Wrap(&err, "s.Create(%q)", subdomain)

	if err := ValidateSubdomain(subdomain); err != nil {
		return sqlcgen.Organization{}, err
	}
	if err := s.AllowClient(ctx, subdomain); err != nil {
		return sqlcgen.Organization{}, err
	}
	// A new org must not inherit a deleted org's headscale database.
	if s.hasFiles(subdomain) {
		return sqlcgen.Organization{}, fmt.Errorf("data directory of subdomain %q already exists", subdomain)
	}

	clientID, err := randomAlphaNum(8)
	if err != nil {
		return sqlcgen.Organization{}, err
	}
	clientID = "os_" + subdomain + "_" + clientID
	clientSecret, err := randomAlphaNum(32)
	if err != nil {
		return sqlcgen.Organization{}, err
	}
	cost := bcrypt.DefaultCost
	if s.cfg.FastOrgs {
		cost = bcrypt.MinCost
	}
	clientSecretHash, err := bcrypt.GenerateFromPassword([]byte(clientSecret), cost)
	if err != nil {
		return sqlcgen.Organization{}, err
	}
	redirectURIsJSON, err := redirectURIs(subdomain, s.cfg.BaseDomain)
	if err != nil {
		return sqlcgen.Organization{}, err
	}
	hsCfg := newHeadscaleConfig(OIDCConfig{Issuer: s.issuer, ClientID: clientID, ClientSecret: clientSecret})
	hsConfig, err := hsCfg.Marshal()
	if err != nil {
		return sqlcgen.Organization{}, err
	}

	// maxLabelAttempts bounds retries when a new tailnet label
	// collides with an existing one.
	const maxLabelAttempts = 5
	var org sqlcgen.Organization
	for attempt := 1; ; attempt++ {
		label := newTailnetLabel()
		// Subdomains created before ValidateSubdomain reserved the label's
		// shape may still have it.
		_, err = s.queries.GetOrganizationBySubdomain(ctx, label)
		if err == nil {
			if attempt < maxLabelAttempts {
				continue
			}
			return sqlcgen.Organization{}, fmt.Errorf("tailnet label %q is an organization's subdomain", label)
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return sqlcgen.Organization{}, err
		}
		org, err = s.insertOrganization(ctx, subdomain, label, clientID, string(clientSecretHash), redirectURIsJSON, hsConfig)
		if err != nil && strings.Contains(err.Error(), "organizations.tailnet_label") && attempt < maxLabelAttempts {
			continue
		}
		if err != nil {
			return sqlcgen.Organization{}, err
		}
		break
	}

	defer s.lockSubdomain(subdomain).mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), startTimeout)
	defer cancel()
	// The stored config, as Ensure would start it with.
	_, startCfg, err := s.loadConfig(ctx, subdomain)
	if err == nil {
		if err = s.admit(ctx, subdomain); err == nil {
			err = s.startLocked(ctx, org.ID, subdomain, startCfg)
		}
	}
	if err != nil {
		if delErr := s.queries.DeleteOrganization(ctx, org.ID); delErr != nil {
			s.logger.Error("delete organization whose headscale didn't start", "subdomain", subdomain, "error", delErr)
		} else if rmErr := s.removeFiles(ctx, subdomain); rmErr != nil {
			s.logger.Error("remove files of organization whose headscale didn't start", "subdomain", subdomain, "error", rmErr)
		}
		return sqlcgen.Organization{}, err
	}
	return org, nil
}

// newTailnetLabel returns a random label for an organization's MagicDNS
// domain. It is unrelated to the subdomain, so certificate transparency logs
// don't reveal which organization a node belongs to. It always matches
// tailnetLabelRe.
func newTailnetLabel() string {
	return "net" + strings.ToLower(rand.Text()[:6])
}

func (s *Service) insertOrganization(
	ctx context.Context,
	subdomain, tailnetLabel, clientID string,
	clientSecretHash, redirectURIsJSON, hsConfig string) (_ sqlcgen.Organization, err error) {
	txQueries, commit, rollback, err := s.queries.StartTx(ctx)
	if err != nil {
		return sqlcgen.Organization{}, err
	}
	defer rollback()

	// Counting in the same transaction as the insert keeps concurrent
	// sign-ups from going over the limit: the pool has one connection, so
	// transactions don't interleave.
	if s.cfg.MaxOrgs > 0 {
		n, err := txQueries.CountOrganizations(ctx)
		if err != nil {
			return sqlcgen.Organization{}, err
		}
		if n >= int64(s.cfg.MaxOrgs) {
			return sqlcgen.Organization{}, ErrMaxOrgs
		}
	}

	org, err := txQueries.CreateOrganization(ctx, sqlcgen.CreateOrganizationParams{
		ID:           xid.New().String(),
		Subdomain:    subdomain,
		TailnetLabel: tailnetLabel,
	})
	if err != nil {
		return sqlcgen.Organization{}, fmt.Errorf("create organization record (already exists?): %w", err)
	}
	if _, err := txQueries.CreateOIDCClient(ctx, sqlcgen.CreateOIDCClientParams{
		ID:               xid.New().String(),
		OrganizationID:   org.ID,
		ClientID:         clientID,
		ClientSecretHash: clientSecretHash,
		RedirectUris:     redirectURIsJSON,
	}); err != nil {
		return sqlcgen.Organization{}, err
	}
	if _, err := txQueries.CreateOrgConfig(ctx, sqlcgen.CreateOrgConfigParams{
		ID:             xid.New().String(),
		OrganizationID: org.ID,
		Path:           HeadscaleConfigKey,
		Content:        hsConfig,
	}); err != nil {
		return sqlcgen.Organization{}, err
	}
	if err := commit(); err != nil {
		return sqlcgen.Organization{}, err
	}
	return org, nil
}

// startLocked creates and launches an hscontrol.Headscale instance for
// subdomain. It listens on a loopback port
// picked by the kernel, reused across restarts of the instance within this
// process; if another process took that port, it retries on a new one.
// Callers hold subdomain's orgLock, so an org's own instances start one at
// a time; different orgs start concurrently.
//
// It returns once the instance serves, or with the reason it doesn't.
func (s *Service) startLocked(ctx context.Context, orgID, subdomain string, hsCfg *HeadscaleConfig) error {
	if s.closed.Load() {
		return errClosed
	}
	if err := s.ensureNoiseKey(ctx, orgID, subdomain); err != nil {
		return err
	}
	rt := s.runtime(subdomain)
	port := int(rt.port.Load())
	for attempt := 1; ; attempt++ {
		if port == 0 {
			var err error
			if port, err = freeLoopbackPort(); err != nil {
				return err
			}
		}
		inst, err := s.launch(ctx, orgID, subdomain, port, hsCfg)
		if _, ok := errors.AsType[*types.ListenerBindError](err); ok && attempt < maxBindAttempts {
			s.logger.Warn("headscale port taken, retrying on another", "subdomain", subdomain, "port", port, "error", err)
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
		if err := s.backups.Add(DBFile(subdomain)); err != nil {
			s.logger.Error("back up organization database", "subdomain", subdomain, "error", err)
		}
		return nil
	}
}

// launch creates subdomain's headscale on port and serves it. It
// returns once the instance serves on port; otherwise it stops the instance
// and returns why, e.g. a *types.ListenerBindError when port is taken. A
// nil instance means createFn built none (tests).
func (s *Service) launch(ctx context.Context, orgID, subdomain string, port int, hsCfg *HeadscaleConfig) (*instance, error) {
	derpSettings := hsCfg.derpSettings()
	derpMap, err := s.derpMapFor(ctx, derpSettings)
	if err != nil {
		return nil, err
	}
	app, err := s.createFn(ctx, headscaleParams{
		orgID:      orgID,
		dataDir:    s.cfg.DataDir,
		subdomain:  subdomain,
		baseDomain: s.cfg.BaseDomain,
		port:       port,
		hsCfg:      hsCfg,
		derpMap:    derpMap,
		certs:      s.certs,
		fast:       s.cfg.FastOrgs,
	})
	if err != nil {
		return nil, fmt.Errorf("create headscale instance for %q: %w", subdomain, err)
	}
	if app == nil {
		return nil, nil
	}

	// Applied before Serve, so that no machine gets an outdated policy.
	policyErr := s.launchPolicy(ctx, app, orgID)
	if policyErr != nil {
		s.logger.Error("apply access control policy", "subdomain", subdomain, "error", policyErr)
	}

	serveCtx, cancel := context.WithCancel(context.Background())
	inst := &instance{
		app:    app,
		client: hscl.NewUnix(SocketPath(s.cfg.DataDir, subdomain)),
		cancel: cancel,
		exited: make(chan struct{}),
	}
	inst.derp.Store(&derpSettings)
	inst.policyStale.Store(policyErr != nil)
	go func() {
		defer close(inst.exited)
		inst.err = app.Serve(serveCtx)
		if inst.err != nil && !errors.Is(inst.err, context.Canceled) {
			s.logger.Error("headscale stopped", "subdomain", subdomain, "error", inst.err)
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

// countRestart makes Status report subdomain as restarting until done is
// called.
func (s *Service) countRestart(subdomain string) (done func()) {
	rt := s.runtime(subdomain)
	rt.restarts.Add(1)
	return func() { rt.restarts.Add(-1) }
}

// restart stops org's running headscale instance (if any) and starts
// a new one from the organization's latest stored config, on the same
// port. It also starts an instance that isn't running, but none whose
// database is missing.
func (s *Service) restart(ctx context.Context, org sqlcgen.Organization) (err error) {
	defer derrors.Wrap(&err, "s.restart(%q)", org.Subdomain)

	defer s.countRestart(org.Subdomain)()
	org, unlock, err := s.lockOrg(ctx, org.ID)
	if err != nil {
		return err
	}
	defer unlock()
	return s.restartLocked(ctx, org.Subdomain)
}

// restartLocked is restart for callers that hold subdomain's orgLock.
func (s *Service) restartLocked(ctx context.Context, subdomain string) error {
	err := s.wakeLocked(ctx, subdomain)
	if errors.Is(err, ErrDatabaseMissing) {
		return nil // the stored config applies once it's restored
	}
	return err
}

// wakeLocked starts subdomain's headscale from its stored config, stopping the
// running instance first, if any. It returns ErrDatabaseMissing rather than
// create a database, and ErrAtCapacity if there's no room. Failed starts are
// recorded for Ensure and Status. Callers hold subdomain's orgLock.
func (s *Service) wakeLocked(ctx context.Context, subdomain string) error {
	org, hsCfg, err := s.loadConfig(ctx, subdomain)
	if err != nil {
		return err
	}
	if !s.hasDatabase(subdomain) {
		return ErrDatabaseMissing
	}
	// A running org keeps its slot; starting a sleeping one needs one.
	if _, ok := s.running(subdomain); !ok {
		if err := s.admit(ctx, subdomain); err != nil {
			return err
		}
	}
	rt := s.runtime(subdomain)
	if err := stopLocked(ctx, rt); err != nil {
		return err
	}
	if err := s.startLocked(ctx, org.ID, subdomain, hsCfg); err != nil {
		now := time.Now()
		rt.startFailed.Store(&now)
		return err
	}
	rt.startFailed.Store(nil)
	return nil
}

// CheckStart starts subdomain's headscale from the stored config, as Ensure
// would but without OIDC, and stops it again. osa runs it on a copy of the
// data, so an upgrade's new version can prove every organization still
// starts before the old one stops.
func (s *Service) CheckStart(ctx context.Context, subdomain string) (err error) {
	defer derrors.Wrap(&err, "s.CheckStart(%q)", subdomain)

	defer s.lockSubdomain(subdomain).mu.Unlock()

	org, hsCfg, err := s.loadConfig(ctx, subdomain)
	if err != nil {
		return err
	}
	if !s.hasDatabase(subdomain) {
		return ErrDatabaseMissing
	}
	// The issuer is ownscale's own server, which may be stopped, e.g. when
	// rolling back a release that didn't start.
	hsCfg.OIDC.Issuer = ""
	ctx, cancel := context.WithTimeout(ctx, startTimeout)
	defer cancel()
	if err := s.startLocked(ctx, org.ID, subdomain, hsCfg); err != nil {
		return err
	}
	return stopLocked(ctx, s.runtime(subdomain))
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

// sleep stops org's headscale instance, keeping its port for when it's woken.
// It's a no-op if the instance isn't running.
func (s *Service) sleep(ctx context.Context, org sqlcgen.Organization) (err error) {
	defer derrors.Wrap(&err, "s.sleep(%q)", org.Subdomain)

	org, unlock, err := s.lockOrg(ctx, org.ID)
	if err != nil {
		return err
	}
	defer unlock()
	s.logger.Info("putting org to sleep", "org", org.Subdomain)
	return s.sleepLocked(ctx, org.Subdomain)
}

// sleepLocked is sleep for callers that hold subdomain's orgLock.
func (s *Service) sleepLocked(ctx context.Context, subdomain string) error {
	rt := s.runtime(subdomain)
	if rt.inst.Load() == nil {
		return nil
	}
	if err := stopLocked(ctx, rt); err != nil {
		return err
	}
	if s.onSleep != nil {
		s.onSleep(subdomain)
	}
	return nil
}

// forgetLocked stops subdomain's headscale, if it runs, and resets its in-memory
// state, as the organization gives up the subdomain. Callers hold subdomain's
// orgLock.
func (s *Service) forgetLocked(ctx context.Context, subdomain string) error {
	rt := s.runtime(subdomain)
	if err := stopLocked(ctx, rt); err != nil {
		return err
	}
	rt.port.Store(0)
	rt.startFailed.Store(nil)
	if s.onSleep != nil {
		s.onSleep(subdomain)
	}
	return nil
}

// admit makes room within config.Config.MaxAwakeOrgs for starting
// subdomain's headscale, which isn't running. At the limit it puts the least
// recently used org without connections to sleep, or returns ErrAtCapacity
// if there's none. It's not synchronized: concurrent wakes may briefly go
// over the limit.
func (s *Service) admit(ctx context.Context, subdomain string) error {
	if s.cfg.MaxAwakeOrgs <= 0 {
		return nil
	}
	for s.awake() >= s.cfg.MaxAwakeOrgs {
		if !s.evictIdlest(ctx, subdomain) {
			s.logger.Warn("too many organizations awake", "subdomain", subdomain, "max", s.cfg.MaxAwakeOrgs)
			return ErrAtCapacity
		}
	}
	return nil
}

// awake counts the running headscale instances.
func (s *Service) awake() int {
	n := 0
	for sub := range s.orgs.Range {
		if _, ok := s.running(sub); ok {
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
		sub  string
		rt   *orgRuntime
		last int64
	}
	var cands []candidate
	for sub, rt := range s.orgs.Range {
		if sub != except && s.runsIdle(sub, 0) {
			cands = append(cands, candidate{sub, rt, rt.lastActivity.Load()})
		}
	}
	slices.SortFunc(cands, func(a, b candidate) int { return cmp.Compare(a.last, b.last) })
	for _, c := range cands {
		if !c.rt.mu.TryLock() {
			continue
		}
		if !s.runsIdle(c.sub, 0) {
			c.rt.mu.Unlock()
			continue
		}
		sleepCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), sleepTimeout)
		err := s.sleepLocked(sleepCtx, c.sub)
		cancel()
		c.rt.mu.Unlock()
		if err != nil {
			s.logger.Warn("evict organization", "subdomain", c.sub, "error", err)
			continue
		}
		s.logger.Info("put organization to sleep to wake another", "subdomain", c.sub, "for", except)
		return true
	}
	return false
}

// deleteOrg stops org's headscale and deletes the organization with
// everything it owns: its rows, files and backup. Failing to remove the
// files is only logged, as the organization is gone by then. It's a no-op if
// org was deleted already.
func (s *Service) deleteOrg(ctx context.Context, org sqlcgen.Organization) (err error) {
	defer derrors.Wrap(&err, "s.deleteOrg(%q)", org.Subdomain)

	// A canceled request must not leave the org half deleted.
	ctx = context.WithoutCancel(ctx)
	org, unlock, err := s.lockOrg(ctx, org.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unlock()
	subdomain := org.Subdomain
	ctx, cancel := context.WithTimeout(ctx, sleepTimeout)
	defer cancel()

	if err := s.forgetLocked(ctx, subdomain); err != nil {
		return err
	}
	if err := s.queries.DeleteOrganization(ctx, org.ID); err != nil {
		return err
	}
	s.logger.Info("deleted organization", "org", subdomain)
	if err := s.removeFiles(ctx, subdomain); err != nil {
		s.logger.Error("remove files of deleted organization", "org", subdomain, "error", err)
	}
	return nil
}

// removeFiles deletes subdomain's data directory and its backup.
func (s *Service) removeFiles(ctx context.Context, subdomain string) error {
	return errors.Join(
		s.backups.Remove(ctx, DBFile(subdomain)),
		os.RemoveAll(filepath.Join(s.cfg.DataDir, subdomain)),
	)
}

// hasFiles reports whether subdomain's data directory exists, e.g. left
// behind by a deleted organization whose cleanup failed.
func (s *Service) hasFiles(subdomain string) bool {
	_, err := os.Stat(filepath.Join(s.cfg.DataDir, subdomain))
	return !errors.Is(err, fs.ErrNotExist)
}

// BackUpAll adds the database of every organization to backups, skipping
// missing ones.
func (s *Service) BackUpAll(ctx context.Context) (err error) {
	defer derrors.Wrap(&err, "s.BackUpAll()")

	orgs, err := s.queries.ListOrganizations(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, org := range orgs {
		if s.hasDatabase(org.Subdomain) {
			errs = append(errs, s.backups.Add(DBFile(org.Subdomain)))
		}
	}
	return errors.Join(errs...)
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
		if !s.runsIdle(org.Subdomain, s.idleTimeout) {
			continue
		}
		slept, err := s.sleepIfIdle(ctx, org.Subdomain)
		if err != nil {
			s.logger.Warn("put idle organization to sleep", "subdomain", org.Subdomain, "error", err)
		} else if slept {
			s.logger.Info("put idle organization to sleep", "subdomain", org.Subdomain)
		}
	}
}

// runsIdle reports whether subdomain's headscale runs without connections and
// went unused for d.
func (s *Service) runsIdle(subdomain string, d time.Duration) bool {
	rt, ok := s.orgs.Load(subdomain)
	if !ok || !rt.idle(time.Now(), d) {
		return false
	}
	_, ok = s.running(subdomain)
	return ok
}

// sleepIfIdle puts subdomain's headscale to sleep unless it was used while
// waiting for the orgLock, and reports whether it did.
func (s *Service) sleepIfIdle(ctx context.Context, subdomain string) (bool, error) {
	defer s.lockSubdomain(subdomain).mu.Unlock()
	if !s.runsIdle(subdomain, s.idleTimeout) {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, sleepTimeout)
	defer cancel()
	if err := s.sleepLocked(ctx, subdomain); err != nil {
		return false, err
	}
	return true, nil
}

// retryPolicies applies the policies that couldn't be applied when they changed.
func (s *Service) retryPolicies(ctx context.Context) {
	for subdomain := range s.orgs.Range {
		inst, ok := s.running(subdomain)
		if !ok || !inst.policyStale.Load() {
			continue
		}
		org, err := s.queries.GetOrganizationBySubdomain(ctx, subdomain)
		if err != nil {
			s.logger.Warn("get organization to apply its policy", "subdomain", subdomain, "error", err)
			continue
		}
		s.SyncPolicy(ctx, org)
	}
}

// randomAlphaNum generates a random alphanumeric string of n characters
// prefixed with "os".
func randomAlphaNum(n int) (_ string, err error) {
	defer derrors.Wrap(&err, "orgs.randomAlphaNum()")

	const chars = "abcdefghijklmnopqrstuvwxyz0123456789"
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	suffix := make([]byte, n)
	for i, b := range buf {
		suffix[i] = chars[int(b)%len(chars)]
	}
	return "os" + string(suffix), nil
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
