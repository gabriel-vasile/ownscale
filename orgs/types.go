package orgs

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/gabriel-vasile/ownscale/derrors"
	"gopkg.in/yaml.v3"
)

const (
	// ConsoleSubdomain is the subdomain serving the ownscale console.
	ConsoleSubdomain = "console"

	// HeadscaleConfigKey is the orgconfigs key under which an organization's
	// HeadscaleConfig is stored as YAML.
	HeadscaleConfigKey = "headscale.yaml"
)

// ConsoleDomain returns the console's domain under baseDomain.
func ConsoleDomain(baseDomain string) string {
	return ConsoleSubdomain + "." + baseDomain
}

// InvalidConfigError is returned when a headscale config fails validation.
type InvalidConfigError struct{ msg string }

// NewInvalidConfigError returns an InvalidConfigError with msg.
func NewInvalidConfigError(msg string) *InvalidConfigError {
	return &InvalidConfigError{msg: msg}
}

func (e *InvalidConfigError) Error() string { return e.msg }

// HeadscaleConfig holds an organization's user-editable headscale settings.
// It is ownscale's source of truth for them; createHeadscale builds
// headscale's types.Config from it.
type HeadscaleConfig struct {
	DNS  DNSConfig  `yaml:"dns"`
	OIDC OIDCConfig `yaml:"oidc"`
	// DERP is nil until the organization changes it; see derpSettings.
	DERP *DERPSettings `yaml:"derp,omitempty"`
}

// DERPSettings are the DERP relays an organization's devices may use.
type DERPSettings struct {
	// Tailscale includes Tailscale's public relays.
	Tailscale bool `json:"tailscale" yaml:"tailscale"`
	// Ownscale includes BuiltinDERPMap.
	Ownscale bool `json:"ownscale" yaml:"ownscale"`
	// Servers are the organization's own DERP servers.
	Servers []DERPServer `json:"servers" yaml:"servers,omitempty"`
}

// DERPServer is a DERP server run by an organization.
type DERPServer struct {
	HostName string `json:"hostName" yaml:"host_name"`
	// IPv4 and IPv6 are optional; devices resolve HostName without them.
	IPv4 string `json:"ipv4" yaml:"ipv4,omitempty"`
	IPv6 string `json:"ipv6" yaml:"ipv6,omitempty"`
}

// derpSettings returns cfg's DERP settings, Tailscale's relays alone if
// the organization never changed them.
func (cfg *HeadscaleConfig) derpSettings() DERPSettings {
	if cfg == nil || cfg.DERP == nil {
		return DERPSettings{Tailscale: true}
	}
	return *cfg.DERP
}

// DNSRecord is an extra DNS record served to an organization's nodes.
type DNSRecord struct {
	Name  string `json:"name" yaml:"name"`
	Type  string `json:"type" yaml:"type"`
	Value string `json:"value" yaml:"value"`
}

// DNSConfig is an organization's tailnet DNS settings.
type DNSConfig struct {
	MagicDNS bool `json:"magicDns" yaml:"magic_dns"`
	// BaseDomain is derived from the organization's tailnet label and is
	// never stored or edited.
	BaseDomain    string      `json:"baseDomain" yaml:"-"`
	Nameservers   Nameservers `json:"nameservers" yaml:"nameservers"`
	SearchDomains []string    `json:"searchDomains" yaml:"search_domains,omitempty"`
	ExtraRecords  []DNSRecord `json:"extraRecords" yaml:"extra_records,omitempty"`
}

// Nameservers lists the DNS resolvers pushed to an organization's nodes.
// Split maps a domain to the resolvers used for it and its subdomains
// instead of Global.
type Nameservers struct {
	Global []string            `json:"global" yaml:"global"`
	Split  map[string][]string `json:"split" yaml:"split"`
}

// OIDCConfig is an organization's headscale OIDC client and login allowlist.
type OIDCConfig struct {
	Issuer         string   `yaml:"issuer"`
	ClientID       string   `yaml:"client_id"`
	ClientSecret   string   `yaml:"client_secret"`
	AllowedDomains []string `yaml:"allowed_domains,omitempty"`
	AllowedGroups  []string `yaml:"allowed_groups,omitempty"`
	AllowedUsers   []string `yaml:"allowed_users,omitempty"`
}

func parseHeadscaleConfig(content string) (*HeadscaleConfig, error) {
	var cfg HeadscaleConfig
	if err := yaml.Unmarshal([]byte(content), &cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}
	return &cfg, nil
}

// Marshal renders cfg as YAML for storage.
func (cfg *HeadscaleConfig) Marshal() (string, error) {
	updated, err := yaml.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("marshal config: %w", err)
	}
	return string(updated), nil
}

var subdomainRe = regexp.MustCompile(`^[a-z0-9]{4,63}$`)

// tailnetLabelRe matches tailnet labels, which share the level below the
// content domain with subdomains when both domains are the same.
var tailnetLabelRe = regexp.MustCompile(`^net[a-z0-9]{6}$`)

var reservedSubdomains = map[string]bool{
	"admin":   true,
	"auth":    true,
	"docs":    true,
	"console": true,
	"derp":    true,
	"www":     true,
}

// ValidateSubdomain reports whether s can be used as an organization's subdomain.
func ValidateSubdomain(s string) (err error) {
	defer derrors.Wrap(&err, "orgs.ValidateSubdomain(%q)", s)

	if !subdomainRe.MatchString(s) {
		return fmt.Errorf("must contain only lowercase letters and digits, at least 4 characters")
	}
	if reservedSubdomains[strings.ToLower(s)] {
		return fmt.Errorf("%q is a reserved subdomain and cannot be used for an organization", s)
	}
	if tailnetLabelRe.MatchString(s) {
		return fmt.Errorf("%q is reserved for tailnet names and cannot be used for an organization", s)
	}
	return nil
}

// newSubdomainRe bounds chosen subdomains to 20 characters, as funnel hosts
// put "<label>-<subdomain>" in one 63-character DNS label.
var newSubdomainRe = regexp.MustCompile(`^[a-z0-9]{4,20}$`)

// protectedWords can't appear in a chosen subdomain, so an organization's
// login server can't pass for ownscale's own hosts or a login page.
var protectedWords = []string{
	"account", "admin", "api", "auth", "billing", "console", "derp", "dex",
	"docs", "headscale", "login", "logout", "mail", "oauth", "oidc",
	"ownscale", "password", "security", "signin", "signup", "sso", "status",
	"support", "tailscale", "verify", "www",
}

// lookAlikeReplacer undoes common character substitutions, like "c0nsole".
// 1 can stand for both l and i, so lookAlike tries both.
var lookAlikeReplacer = strings.NewReplacer(
	"0", "o", "3", "e", "4", "a", "5", "s", "7", "t", "rn", "m", "vv", "w",
)

// lookAlike returns the protected word s resembles, or "". Words of up to
// four letters only count as a prefix, as they're inside too many unrelated
// names (e.g. "index").
func lookAlike(s string) string {
	base := lookAlikeReplacer.Replace(s)
	for _, v := range []string{s, strings.ReplaceAll(base, "1", "l"), strings.ReplaceAll(base, "1", "i")} {
		for _, w := range protectedWords {
			if strings.HasPrefix(v, w) || len(w) > 4 && strings.Contains(v, w) {
				return w
			}
		}
	}
	return ""
}

// InvalidSubdomainError tells why a subdomain can't be chosen. Reason is
// meant for the user.
type InvalidSubdomainError struct {
	Reason string
}

func (e *InvalidSubdomainError) Error() string { return e.Reason }

// ValidateNewSubdomain reports whether an organization may switch to
// subdomain s, with an *InvalidSubdomainError if not. It's stricter than
// ValidateSubdomain, which older subdomains only had to pass.
func ValidateNewSubdomain(s string) (err error) {
	defer derrors.Wrap(&err, "orgs.ValidateNewSubdomain(%q)", s)

	if !newSubdomainRe.MatchString(s) {
		return &InvalidSubdomainError{"Use 4 to 20 lowercase letters and digits."}
	}
	if ValidateSubdomain(s) != nil {
		return &InvalidSubdomainError{fmt.Sprintf("%q is reserved.", s)}
	}
	if w := lookAlike(s); w != "" {
		return &InvalidSubdomainError{fmt.Sprintf("%q looks too much like %q.", s, w)}
	}
	return nil
}

// newHeadscaleConfig returns the initial config for an organization:
// MagicDNS on, and the OIDC client credentials.
func newHeadscaleConfig(oidc OIDCConfig) *HeadscaleConfig {
	return &HeadscaleConfig{
		DNS: DNSConfig{
			MagicDNS:    true,
			Nameservers: Nameservers{Global: []string{"1.1.1.1"}},
		},
		OIDC: oidc,
	}
}
