// Package orgs provisions and manages organizations and their in-process
// headscale instances.
package orgs

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/juanfont/headscale/hscontrol"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/util"
	"github.com/rs/xid"
	"golang.org/x/crypto/bcrypt"
	"tailscale.com/tailcfg"

	"github.com/gabriel-vasile/ownscale/backup"
	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
	"github.com/gabriel-vasile/ownscale/utils"
)

const maxSubdomainAttempts = 5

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
	return &OrgService{
		svc:       s,
		orgID:     org.ID,
		subdomain: org.Subdomain,
		domain:    s.tailnetDomain(org.TailnetLabel),
	}
}

// hasDatabase reports whether subdomain's headscale database exists, which
// its headscale created when it first started.
func (s *Service) hasDatabase(subdomain string) bool {
	_, err := os.Stat(sqlitePath(s.cfg.DataDir, subdomain))
	return err == nil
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
