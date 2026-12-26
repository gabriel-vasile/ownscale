package orgs

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/rs/xid"
	"github.com/tailscale/hujson"
	"tailscale.com/util/dnsname"

	"github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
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
	// del deletes the org; see Delete.
	del func(ctx context.Context) error
	// rename changes the org's subdomain; see Rename.
	rename func(ctx context.Context, subdomain string) error
	// pushDERP switches the org's running headscale to the DERP map of
	// the given settings.
	pushDERP func(ctx context.Context, d DERPSettings) error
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

// applyHeadscaleConfig persists cfg to the orgconfigs row and restarts its
// headscale instance so the new config takes effect. If the restart fails
// the org is unavailable until a later save or start succeeds.
// extraWrites runs within the same short transaction as the config row
// write.
//
// This function is NOT a single big transaction because restarting
// headscale might take time and we don't want to block the db on it.
func (o *OrgService) applyHeadscaleConfig(ctx context.Context, cfg *HeadscaleConfig, extraWrites func(ctx context.Context, txQueries *sqlcgen.Queries) error) (err error) {
	defer derrors.Wrap(&err, "o.applyHeadscaleConfig(%q, %q)", o.orgID, o.subdomain)

	if err := validateDNSSettings(cfg.DNS); err != nil {
		return err
	}
	updated, err := cfg.Marshal()
	if err != nil {
		return err
	}

	if err := o.persistConfig(ctx, updated, extraWrites); err != nil {
		return err
	}
	if err := o.restart(ctx); err != nil {
		return fmt.Errorf("restart headscale: %w", err)
	}
	return nil
}

// persistConfig runs extraWrites (if non-nil) and upserts o's
// HeadscaleConfigKey orgconfigs row to updated, in one transaction.
func (o *OrgService) persistConfig(
	ctx context.Context,
	updated string,
	extraWrites func(ctx context.Context, txQueries *sqlcgen.Queries) error,
) (err error) {
	defer derrors.Wrap(&err, "o.persistConfig(%q)", o.orgID)

	txQueries, commit, rollback, err := o.queries.StartTx(ctx)
	if err != nil {
		return fmt.Errorf("start transaction: %w", err)
	}
	defer rollback()

	if extraWrites != nil {
		if err := extraWrites(ctx, txQueries); err != nil {
			return err
		}
	}

	if _, err := txQueries.UpsertOrgConfig(ctx, sqlcgen.UpsertOrgConfigParams{
		ID:             xid.New().String(),
		OrganizationID: o.orgID,
		Path:           HeadscaleConfigKey,
		Content:        updated,
	}); err != nil {
		return fmt.Errorf("save config: %w", err)
	}

	if err := commit(); err != nil {
		return fmt.Errorf("commit config: %w", err)
	}
	return nil
}

// authRestrictionsConfigKey is the orgconfigs key under which the HuJSON
// OIDC login allowlist is stored as the user wrote it.
const authRestrictionsConfigKey = "oidc_restrictions"

// authRestrictionsNotesConfigKey is the orgconfigs key under which
// free-form notes about the OIDC login allowlist are stored.
const authRestrictionsNotesConfigKey = "oidc_restrictions_notes"

const defaultAuthRestrictions = `{
	// Start a line with // to leave a comment.
	"domains": [],
	"groups":  [],
	"users":   [],
}

`

type authRestrictions struct {
	Domains []string `json:"domains"`
	Groups  []string `json:"groups"`
	Users   []string `json:"users"`
}

// GetAuthRestrictions returns o's stored OIDC login allowlist as HuJSON.
func (o *OrgService) GetAuthRestrictions(ctx context.Context) (_ string, err error) {
	defer derrors.Wrap(&err, "o.GetAuthRestrictions(%q)", o.orgID)

	cfg, err := o.queries.GetOrgConfig(ctx, sqlcgen.GetOrgConfigParams{
		OrganizationID: o.orgID,
		Path:           authRestrictionsConfigKey,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return defaultAuthRestrictions, nil
		}
		return "", err
	}
	return cfg.Content, nil
}

// SetAuthRestrictions validates content as HuJSON, persists it as o's
// OIDC login allowlist (orgconfigs), then patches the equivalent
// domains/groups/users into o's HeadscaleConfig and restarts headscale.
func (o *OrgService) SetAuthRestrictions(ctx context.Context, content string) (err error) {
	defer derrors.Wrap(&err, "o.SetAuthRestrictions(%q)", o.orgID)

	val, err := hujson.Parse([]byte(content))
	if err != nil {
		return err
	}
	val.Standardize()
	var r authRestrictions
	if err := json.Unmarshal(val.Pack(), &r); err != nil {
		return err
	}
	r, err = validateAuthRestrictions(r)
	if err != nil {
		return err
	}

	cfg, err := o.getHeadscaleConfig(ctx)
	if err != nil {
		return err
	}
	cfg.OIDC.AllowedDomains = r.Domains
	cfg.OIDC.AllowedGroups = r.Groups
	cfg.OIDC.AllowedUsers = r.Users

	normalized, err := json.Marshal(r)
	if err != nil {
		return err
	}

	applyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyHeadscaleConfigTimeout)
	defer cancel()

	return o.applyHeadscaleConfig(applyCtx, cfg, func(ctx context.Context, txQueries *sqlcgen.Queries) error {
		_, err := txQueries.UpsertOrgConfig(ctx, sqlcgen.UpsertOrgConfigParams{
			ID:             xid.New().String(),
			OrganizationID: o.orgID,
			Path:           authRestrictionsConfigKey,
			Content:        string(normalized),
		})
		return err
	})
}

// GetAuthRestrictionsNotes returns o's stored free-form notes about its
// OIDC login allowlist, or "" if none are stored yet.
func (o *OrgService) GetAuthRestrictionsNotes(ctx context.Context) (_ string, err error) {
	defer derrors.Wrap(&err, "o.GetAuthRestrictionsNotes(%q)", o.orgID)

	cfg, err := o.queries.GetOrgConfig(ctx, sqlcgen.GetOrgConfigParams{
		OrganizationID: o.orgID,
		Path:           authRestrictionsNotesConfigKey,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return "", nil
		}
		return "", err
	}
	return cfg.Content, nil
}

// SetAuthRestrictionsNotes persists notes as o's free-form notes about
// its OIDC login allowlist. Unlike SetAuthRestrictions, this doesn't
// affect headscale's config, so it's a plain orgconfigs write with no
// restart.
func (o *OrgService) SetAuthRestrictionsNotes(ctx context.Context, notes string) (err error) {
	defer derrors.Wrap(&err, "o.SetAuthRestrictionsNotes(%q)", o.orgID)

	_, err = o.queries.UpsertOrgConfig(ctx, sqlcgen.UpsertOrgConfigParams{
		ID:             xid.New().String(),
		OrganizationID: o.orgID,
		Path:           authRestrictionsNotesConfigKey,
		Content:        notes,
	})
	return err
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
// and restarts headscale so it's applied.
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

	cfg, err := o.getHeadscaleConfig(ctx)
	if err != nil {
		return err
	}
	cfg.DNS = dns

	applyCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), applyHeadscaleConfigTimeout)
	defer cancel()

	return o.applyHeadscaleConfig(applyCtx, cfg, nil)
}

// maxAuthRestrictionsEntryLen bounds a single domain/group/user entry in
// the OIDC login allowlist.
const maxAuthRestrictionsEntryLen = 256

// validateAuthRestrictions rejects malformed or duplicate entries in r and
// returns a normalized copy: domains must be valid domain names and users
// must be valid email addresses, both lowercased since headscale matches
// them against the OIDC email claim with a case-sensitive comparison.
// Groups are left as-is (trimmed only), since IdP group names are
// case-sensitive by convention and headscale matches them verbatim.
func validateAuthRestrictions(r authRestrictions) (authRestrictions, error) {
	domains := make([]string, len(r.Domains))
	seenDomains := make(map[string]bool, len(r.Domains))
	for i, d := range r.Domains {
		fqdn, ok := parseDomain(d)
		if !ok {
			return authRestrictions{}, NewInvalidConfigError(fmt.Sprintf("invalid email domain %q", d))
		}
		key := fqdn.WithoutTrailingDot()
		if seenDomains[key] {
			return authRestrictions{}, NewInvalidConfigError(fmt.Sprintf("duplicate email domain %q", d))
		}
		seenDomains[key] = true
		domains[i] = key
	}

	groups := make([]string, len(r.Groups))
	seenGroups := make(map[string]bool, len(r.Groups))
	for i, g := range r.Groups {
		g = strings.TrimSpace(g)
		if g == "" {
			return authRestrictions{}, NewInvalidConfigError("group must not be empty")
		}
		if len(g) > maxAuthRestrictionsEntryLen {
			return authRestrictions{}, NewInvalidConfigError(fmt.Sprintf("group %q is too long", g))
		}
		if seenGroups[g] {
			return authRestrictions{}, NewInvalidConfigError(fmt.Sprintf("duplicate group %q", g))
		}
		seenGroups[g] = true
		groups[i] = g
	}

	users := make([]string, len(r.Users))
	seenUsers := make(map[string]bool, len(r.Users))
	for i, u := range r.Users {
		trimmed := strings.TrimSpace(u)
		addr, err := mail.ParseAddress(trimmed)
		if err != nil || addr.Address != trimmed || addr.Name != "" {
			return authRestrictions{}, NewInvalidConfigError(fmt.Sprintf("invalid email address %q", u))
		}
		if len(u) > maxAuthRestrictionsEntryLen {
			return authRestrictions{}, NewInvalidConfigError(fmt.Sprintf("email address %q is too long", u))
		}
		key := strings.ToLower(addr.Address)
		if seenUsers[key] {
			return authRestrictions{}, NewInvalidConfigError(fmt.Sprintf("duplicate email address %q", u))
		}
		seenUsers[key] = true
		users[i] = key
	}

	return authRestrictions{Domains: domains, Groups: groups, Users: users}, nil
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
	cfg, err := o.getHeadscaleConfig(ctx)
	if err != nil {
		return err
	}
	cfg.DERP = &d
	updated, err := cfg.Marshal()
	if err != nil {
		return err
	}
	if err := o.persistConfig(ctx, updated, nil); err != nil {
		return err
	}
	return o.pushDERP(ctx, d)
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
