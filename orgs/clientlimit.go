package orgs

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"sync"
	"time"

	"github.com/gabriel-vasile/ownscale/derrors"
)

// clientWindow is how long an organization counts against a client's
// config.Config.MaxOrgsPerIP after the client last used it.
const clientWindow = time.Hour

// ErrClientLimit is returned when a client address would use more than
// config.Config.MaxOrgsPerIP different organizations within clientWindow.
var ErrClientLimit = errors.New("too many organizations used from this address")

type clientCtxKey struct{}

// WithClient returns ctx carrying the address of the client making the
// request, which AllowClient limits. An unparsable remoteAddr leaves ctx as is.
func WithClient(ctx context.Context, remoteAddr string) context.Context {
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return ctx
	}
	addr := ap.Addr().Unmap()
	if addr.Is6() {
		// A single host can use any address in its /64.
		return context.WithValue(ctx, clientCtxKey{}, netip.PrefixFrom(addr, 64).Masked().String())
	}
	return context.WithValue(ctx, clientCtxKey{}, addr.String())
}

// WithoutClient returns ctx without the client's address, for requests from
// services that act for many organizations.
func WithoutClient(ctx context.Context) context.Context {
	return context.WithValue(ctx, clientCtxKey{}, "")
}

// AllowClient returns ErrClientLimit if the client in ctx (see WithClient)
// would exceed config.Config.MaxOrgsPerIP by using orgID. Every use
// counts, not only wakes, so a client can't keep orgs awake by touching them
// while waking others. A ctx without a client is never limited. It doesn't
// check that orgID exists.
func (s *Service) AllowClient(ctx context.Context, orgID string) error {
	client, ok := ctx.Value(clientCtxKey{}).(string)
	if !ok || client == "" || s.cfg.MaxOrgsPerIP <= 0 {
		return nil
	}
	if !s.clients.allow(time.Now(), client, orgID, s.cfg.MaxOrgsPerIP) {
		s.logger.Warn("client uses too many organizations", "client", client, "org_id", orgID, "max", s.cfg.MaxOrgsPerIP)
		return ErrClientLimit
	}
	return nil
}

// Resolve returns the ID of the organization with subdomain, or ErrUnknownOrg.
// It counts as a use by the client in ctx (see AllowClient), also if there is
// no such organization, so that a client can't look for existing ones.
func (s *Service) Resolve(ctx context.Context, subdomain string) (_ string, err error) {
	defer derrors.Wrap(&err, "s.Resolve(%q)", subdomain)

	org, err := s.queries.GetOrganizationBySubdomain(ctx, subdomain)
	if errors.Is(err, sql.ErrNoRows) {
		return "", cmp.Or(s.AllowClient(ctx, subdomain), ErrUnknownOrg)
	}
	if err != nil {
		return "", err
	}
	return org.ID, s.AllowClient(ctx, org.ID)
}

// clientLimiter remembers when each client last used each organization.
type clientLimiter struct {
	mu sync.Mutex
	// used maps a client to its organizations' last use.
	used map[string]map[string]time.Time
	// swept is when all clients were last pruned.
	swept time.Time
}

// allow records that client uses orgID at now and reports whether that
// keeps it within max organizations in the last clientWindow.
func (l *clientLimiter) allow(now time.Time, client, orgID string, max int) bool {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Without sweeping, clients that never return would stay forever.
	if now.Sub(l.swept) >= clientWindow {
		for c := range l.used {
			l.prune(now, c)
		}
		l.swept = now
	}
	l.prune(now, client)
	orgs := l.used[client]
	if _, ok := orgs[orgID]; !ok && len(orgs) >= max {
		return false
	}
	if orgs == nil {
		orgs = make(map[string]time.Time)
		if l.used == nil {
			l.used = make(map[string]map[string]time.Time)
		}
		l.used[client] = orgs
	}
	orgs[orgID] = now
	return true
}

// prune forgets client's organizations it didn't use within clientWindow.
func (l *clientLimiter) prune(now time.Time, client string) {
	orgs := l.used[client]
	for id, last := range orgs {
		if now.Sub(last) >= clientWindow {
			delete(orgs, id)
		}
	}
	if len(orgs) == 0 {
		delete(l.used, client)
	}
}
