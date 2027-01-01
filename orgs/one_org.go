package orgs

import (
	"context"
	"fmt"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/rs/xid"
	"tailscale.com/util/dnsname"

	"github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// applyHeadscaleConfigTimeout bounds the context timeout used when
// writing and applying a new headscale config.
const applyHeadscaleConfigTimeout = 45 * time.Second

// OrgService holds methods for operating on a single organization.
type OrgService struct {
	queries   *db.TxQueries
	orgID     string
	subdomain string
	// domain is the org's MagicDNS domain.
	domain string
	// restart restarts the org's headscale so it picks up its stored config.
	restart func(ctx context.Context) error
	// sleep stops the org's headscale until its next use.
	sleep func(ctx context.Context) error
	// withClient calls f with a client for the org; see WithClient.
	withClient func(ctx context.Context, f func(*hscl.Client) error) error
	// del deletes the org; see Delete.
	del func(ctx context.Context) error
	// rename changes the org's subdomain; see Rename.
	rename func(ctx context.Context, subdomain string) error
	// setDNS stores DNS settings and restarts the org's headscale with them.
	setDNS func(ctx context.Context, dns DNSConfig) error
	// setDERP stores DERP settings and switches the org's running headscale
	// to their DERP map.
	setDERP func(ctx context.Context, d DERPSettings) error
}

// Delete stops o's headscale and deletes the organization with its
// members, machines, settings, files and backup.
func (o *OrgService) Delete(ctx context.Context) (err error) {
	defer derrors.Wrap(&err, "o.Delete(%q)", o.subdomain)
	return o.del(ctx)
}

// Rename changes o's subdomain, and so its login server, to subdomain. It
// fails with ErrHasMachines once the tailnet has machines, ErrRenameLimit
// after MaxSubdomainChanges, ErrSubdomainTaken, or an
// *InvalidSubdomainError.
func (o *OrgService) Rename(ctx context.Context, subdomain string) (err error) {
	defer derrors.Wrap(&err, "o.Rename(%q, %q)", o.subdomain, subdomain)
	return o.rename(ctx, subdomain)
}

// Sleep stops o's headscale to free its resources, closing its device
// connections. It starts again on next use. A no-op if it isn't running.
func (o *OrgService) Sleep(ctx context.Context) (err error) {
	defer derrors.Wrap(&err, "o.Sleep(%q)", o.subdomain)
	return o.sleep(ctx)
}

// Restart restarts o's headscale, or starts it if it sleeps. That closes
// device connections and forgets the logins still waiting to be confirmed.
func (o *OrgService) Restart(ctx context.Context) (err error) {
	defer derrors.Wrap(&err, "o.Restart(%q)", o.subdomain)
	return o.restart(ctx)
}

// WithClient calls f with a client for o's headscale, starting it first if it
// sleeps. Until f returns, o can't be renamed, deleted, restarted or put to
// sleep, so f must not do any of that itself.
func (o *OrgService) WithClient(ctx context.Context, f func(*hscl.Client) error) (err error) {
	defer derrors.Wrap(&err, "o.WithClient(%q)", o.subdomain)
	return o.withClient(ctx, f)
}

func (o *OrgService) getHeadscaleConfig(ctx context.Context) (_ *HeadscaleConfig, err error) {
	defer derrors.Wrap(&err, "o.getHeadscaleConfig(%q)", o.orgID)

	row, err := o.queries.GetOrgConfig(ctx, sqlcgen.GetOrgConfigParams{
		OrganizationID: o.orgID,
		Path:           HeadscaleConfigKey,
	})
	if err != nil {
		return nil, err
	}
	cfg, err := parseHeadscaleConfig(row.Content)
	if err != nil {
		return nil, err
	}
	cfg.DNS.BaseDomain = o.domain
	return cfg, nil
}

// editConfig changes the stored config of organization orgID with edit, then
// applies it with apply. It holds the orgLock throughout, so that concurrent
// edits don't undo each other and headscale runs the stored config.
func (s *Service) editConfig(ctx context.Context, orgID string, edit func(*HeadscaleConfig),
	apply func(ctx context.Context, subdomain string) error) (err error) {
	defer derrors.Wrap(&err, "s.editConfig(%q)", orgID)

	// A canceled request must not leave a stored config unapplied.
	ctx = context.WithoutCancel(ctx)
	org, unlock, err := s.lockOrg(ctx, orgID)
	if err != nil {
		return err
	}
	defer unlock()
	ctx, cancel := context.WithTimeout(ctx, applyHeadscaleConfigTimeout)
	defer cancel()

	_, cfg, err := s.loadConfig(ctx, org.Subdomain)
	if err != nil {
		return err
	}
	edit(cfg)
	updated, err := cfg.Marshal()
	if err != nil {
		return err
	}
	if _, err := s.queries.UpsertOrgConfig(ctx, sqlcgen.UpsertOrgConfigParams{
		ID:             xid.New().String(),
		OrganizationID: orgID,
		Path:           HeadscaleConfigKey,
		Content:        updated,
	}); err != nil {
		return err
	}
	return apply(ctx, org.Subdomain)
}

// GetDNSSettings returns o's stored DNS settings.
func (o *OrgService) GetDNSSettings(ctx context.Context) (_ DNSConfig, err error) {
	defer derrors.Wrap(&err, "o.GetDNSSettings(%q)", o.orgID)

	cfg, err := o.getHeadscaleConfig(ctx)
	if err != nil {
		return DNSConfig{}, err
	}
	return normalizeDNSConfig(cfg.DNS), nil
}

// NewCertsThisWeek returns how many certificate names o got for the first
// time in the last week.
func (o *OrgService) NewCertsThisWeek(ctx context.Context) (_ int64, err error) {
	defer derrors.Wrap(&err, "o.NewCertsThisWeek(%q)", o.orgID)
	return o.queries.CountCertNamesThisWeek(ctx, o.orgID)
}

// SetDNSSettings validates dns, persists it into o's HeadscaleConfig,
// and restarts headscale so it's applied. If the restart fails the org is
// unavailable until a later save or start succeeds.
func (o *OrgService) SetDNSSettings(ctx context.Context, dns DNSConfig) (err error) {
	defer derrors.Wrap(&err, "o.SetDNSSettings(%q)", o.orgID)

	dns.BaseDomain = o.domain
	if err := validateDNSSettings(dns); err != nil {
		return err
	}
	split, err := canonicalSplitDNS(dns.Nameservers.Split, dns.BaseDomain)
	if err != nil {
		return err
	}
	dns.Nameservers.Split = split

	return o.setDNS(ctx, dns)
}

// validateDNSSettings rejects an empty base domain, invalid nameservers and
// search domains, invalid or duplicate records.
func validateDNSSettings(dns DNSConfig) error {
	if strings.TrimSpace(dns.BaseDomain) == "" {
		return NewInvalidConfigError("tailnet name must not be empty")
	}

	for _, ns := range dns.Nameservers.Global {
		if !validNameserver(ns) {
			return NewInvalidConfigError(fmt.Sprintf("nameserver %q must be an IP address or an https:// DNS-over-HTTPS URL", ns))
		}
	}
	for domain, nameservers := range dns.Nameservers.Split {
		if len(nameservers) == 0 {
			return NewInvalidConfigError(fmt.Sprintf("split DNS domain %q needs at least one nameserver", domain))
		}
		for _, ns := range nameservers {
			if !validNameserver(ns) {
				return NewInvalidConfigError(fmt.Sprintf("nameserver %q for %q must be an IP address or an https:// DNS-over-HTTPS URL", ns, domain))
			}
		}
	}

	for _, d := range dns.SearchDomains {
		if _, ok := parseDomain(d); !ok {
			return NewInvalidConfigError(fmt.Sprintf("invalid search domain %q", d))
		}
	}

	seen := make(map[[2]string]bool, len(dns.ExtraRecords))
	for _, r := range dns.ExtraRecords {
		if strings.TrimSpace(r.Name) == "" {
			return NewInvalidConfigError("DNS record name must not be empty")
		}
		if strings.TrimSpace(r.Value) == "" {
			return NewInvalidConfigError("DNS record value must not be empty for " + r.Name)
		}
		if _, ok := parseDomain(r.Name); !ok {
			return NewInvalidConfigError(fmt.Sprintf("invalid DNS record name %q", r.Name))
		}
		typ := strings.ToUpper(r.Type)
		if !validRecordValue(typ, r.Value) {
			return NewInvalidConfigError(fmt.Sprintf("invalid %s record value %q for %s", typ, r.Value, r.Name))
		}
		key := [2]string{r.Name, typ}
		if seen[key] {
			return NewInvalidConfigError("duplicate DNS record " + r.Name + " of type " + typ)
		}
		seen[key] = true
	}

	return nil
}

// validRecordValue reports whether value suits a DNS record of type typ.
func validRecordValue(typ, value string) bool {
	switch typ {
	case "A":
		addr, err := netip.ParseAddr(value)
		return err == nil && addr.Is4()
	case "AAAA":
		addr, err := netip.ParseAddr(value)
		return err == nil && addr.Is6() && !addr.Is4In6()
	}
	return false
}

// validNameserver reports whether ns is a resolver headscale passes on to
// nodes; it silently drops anything else, so reject it up front instead.
func validNameserver(ns string) bool {
	if _, err := netip.ParseAddr(ns); err == nil {
		return true
	}
	u, err := url.Parse(ns)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// canonicalSplitDNS returns split with each domain lowercased and without
// a trailing dot, so equivalent spellings can't become separate entries.
// It rejects invalid domains and ones that would shadow MagicDNS names
// under baseDomain.
func canonicalSplitDNS(split map[string][]string, baseDomain string) (map[string][]string, error) {
	base, err := dnsname.ToFQDN(strings.ToLower(strings.TrimSpace(baseDomain)))
	if err != nil {
		return nil, NewInvalidConfigError(fmt.Sprintf("invalid tailnet name %q", baseDomain))
	}

	out := make(map[string][]string, len(split))
	for domain, nameservers := range split {
		fqdn, ok := parseDomain(domain)
		if !ok {
			return nil, NewInvalidConfigError(fmt.Sprintf("invalid split DNS domain %q", domain))
		}
		if base.Contains(fqdn) {
			return nil, NewInvalidConfigError(fmt.Sprintf("split DNS domain %q is inside the tailnet name %q", domain, baseDomain))
		}
		key := fqdn.WithoutTrailingDot()
		if _, ok := out[key]; ok {
			return nil, NewInvalidConfigError(fmt.Sprintf("duplicate split DNS domain %q", key))
		}
		out[key] = nameservers
	}
	return out, nil
}

// parseDomain lowercases s and reports whether it's a non-root domain made
// of hostname-style labels.
func parseDomain(s string) (dnsname.FQDN, bool) {
	fqdn, err := dnsname.ToFQDN(strings.ToLower(strings.TrimSpace(s)))
	if err != nil || fqdn.NumLabels() == 0 {
		return "", false
	}
	for label := range strings.SplitSeq(fqdn.WithoutTrailingDot(), ".") {
		if dnsname.ValidLabel(label) != nil {
			return "", false
		}
	}
	return fqdn, true
}

// normalizeDNSConfig fills in empty slices for nil slice fields so the
// JSON response always has arrays (never null) for the frontend.
func normalizeDNSConfig(dns DNSConfig) DNSConfig {
	if dns.Nameservers.Global == nil {
		dns.Nameservers.Global = []string{}
	}
	if dns.Nameservers.Split == nil {
		dns.Nameservers.Split = map[string][]string{}
	}
	if dns.SearchDomains == nil {
		dns.SearchDomains = []string{}
	}
	if dns.ExtraRecords == nil {
		dns.ExtraRecords = []DNSRecord{}
	}
	return dns
}

// maxDERPServers bounds an organization's own DERP servers, which use
// the custom regions from firstCustomDERPRegionID up to 999.
const maxDERPServers = 50

// GetDERPSettings returns o's DERP settings.
func (o *OrgService) GetDERPSettings(ctx context.Context) (_ DERPSettings, err error) {
	defer derrors.Wrap(&err, "o.GetDERPSettings(%q)", o.orgID)

	cfg, err := o.getHeadscaleConfig(ctx)
	if err != nil {
		return DERPSettings{}, err
	}
	d := cfg.derpSettings()
	if d.Servers == nil {
		d.Servers = []DERPServer{}
	}
	return d, nil
}

// SetDERPSettings validates and stores d, and switches o's running
// headscale to its DERP map without a restart.
func (o *OrgService) SetDERPSettings(ctx context.Context, d DERPSettings) (err error) {
	defer derrors.Wrap(&err, "o.SetDERPSettings(%q)", o.orgID)

	d, err = normalizeDERPSettings(d)
	if err != nil {
		return err
	}
	return o.setDERP(ctx, d)
}

// normalizeDERPSettings trims d's servers and checks they're usable, and
// that d uses at least one relay.
func normalizeDERPSettings(d DERPSettings) (DERPSettings, error) {
	if len(d.Servers) > maxDERPServers {
		return d, NewInvalidConfigError(fmt.Sprintf("at most %d DERP servers are allowed", maxDERPServers))
	}
	servers := make([]DERPServer, 0, len(d.Servers))
	seen := map[string]bool{}
	for _, srv := range d.Servers {
		fqdn, ok := parseDomain(srv.HostName)
		if !ok {
			return d, NewInvalidConfigError(fmt.Sprintf("invalid DERP server hostname %q", srv.HostName))
		}
		host := fqdn.WithoutTrailingDot()
		if seen[host] {
			return d, NewInvalidConfigError(fmt.Sprintf("duplicate DERP server %q", host))
		}
		seen[host] = true
		ipv4 := strings.TrimSpace(srv.IPv4)
		if ip, err := netip.ParseAddr(ipv4); ipv4 != "" && (err != nil || !ip.Is4()) {
			return d, NewInvalidConfigError(fmt.Sprintf("invalid IPv4 address %q for DERP server %q", srv.IPv4, host))
		}
		ipv6 := strings.TrimSpace(srv.IPv6)
		if ip, err := netip.ParseAddr(ipv6); ipv6 != "" && (err != nil || !ip.Is6() || ip.Is4In6()) {
			return d, NewInvalidConfigError(fmt.Sprintf("invalid IPv6 address %q for DERP server %q", srv.IPv6, host))
		}
		servers = append(servers, DERPServer{HostName: host, IPv4: ipv4, IPv6: ipv6})
	}
	d.Servers = servers
	if !d.Tailscale && !d.Ownscale && len(d.Servers) == 0 {
		return d, NewInvalidConfigError("choose at least one set of DERP servers")
	}
	return d, nil
}
