package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"testing"

	"github.com/gabriel-vasile/ownscale/orgs"
	"tailscale.com/tailcfg"
)

func TestGetDNSSettingsReflectsProvisionedDefaults(t *testing.T) {
	h, _, users := newOrgTestHandlers(t, RoleMember)

	out, err := h.getDNSSettings(userContext(t, users[0]), &struct{}{})
	if err != nil {
		t.Fatalf("getDNSSettings: %v", err)
	}
	resp := out.Body
	if !resp.DNS.MagicDNS {
		t.Error("MagicDNS = false, want true (headscale's default)")
	}
	if want := "netacme.example.com"; resp.DNS.BaseDomain != want {
		t.Errorf("BaseDomain = %q, want %q", resp.DNS.BaseDomain, want)
	}
	if resp.CanManage {
		t.Error("canManage = true for a plain member, want false")
	}
	if resp.HTTPSCertificates {
		t.Error("httpsCertificates = true without a DNS provider, want false")
	}
	// The frontend iterates over split, so it must be {} rather than null.
	if resp.DNS.Nameservers.Split == nil {
		t.Error("split = nil, want an empty map")
	}
}

func TestUpdateDNSSettings(t *testing.T) {
	valid := orgs.DNSConfig{
		MagicDNS: true,
		Nameservers: orgs.Nameservers{
			Global: []string{"1.1.1.1", "8.8.8.8"},
			Split:  map[string][]string{"Corp.Example.com.": {"10.0.0.53"}},
		},
		SearchDomains: []string{"internal.acme.example.com"},
		ExtraRecords:  []orgs.DNSRecord{{Name: "server.acme.ownscale", Type: "A", Value: "10.0.0.1"}},
	}
	tests := []struct {
		name       string
		role       string
		in         orgs.DNSConfig
		wantStatus int
	}{
		{"member", RoleMember, valid, http.StatusForbidden},
		{"invalid nameserver", RoleOwner, orgs.DNSConfig{Nameservers: orgs.Nameservers{Global: []string{"not-an-ip"}}}, http.StatusBadRequest},
		{"owner", RoleOwner, valid, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _, users := newOrgTestHandlers(t, tt.role)
			ctx := userContext(t, users[0])

			_, err := h.updateDNSSettings(ctx, &struct{ Body orgs.DNSConfig }{tt.in})
			if got := statusOf(t, err); got != tt.wantStatus {
				t.Fatalf("status = %d, want %d (%v)", got, tt.wantStatus, err)
			}
			if tt.wantStatus != http.StatusOK {
				return
			}

			out, err := h.getDNSSettings(ctx, &struct{}{})
			if err != nil {
				t.Fatalf("getDNSSettings: %v", err)
			}
			dns := out.Body.DNS
			if !slices.Equal(dns.Nameservers.Global, valid.Nameservers.Global) {
				t.Errorf("Nameservers = %v, want %v", dns.Nameservers.Global, valid.Nameservers.Global)
			}
			if !reflect.DeepEqual(dns.ExtraRecords, valid.ExtraRecords) {
				t.Errorf("ExtraRecords = %v, want %v", dns.ExtraRecords, valid.ExtraRecords)
			}
			if got := dns.Nameservers.Split["corp.example.com"]; !slices.Equal(got, []string{"10.0.0.53"}) {
				t.Errorf("Split = %v, want corp.example.com -> [10.0.0.53]", dns.Nameservers.Split)
			}
			if !out.Body.CanManage {
				t.Error("canManage = false for an owner, want true")
			}
		})
	}
}

func TestUpdateDERPSettings(t *testing.T) {
	defaults := orgs.DERPSettings{Tailscale: true, Servers: []orgs.DERPServer{}}
	tests := []struct {
		name       string
		role       string
		in         orgs.DERPSettings
		wantStatus int
		want       orgs.DERPSettings
	}{
		{"member", RoleMember, orgs.DERPSettings{Ownscale: true}, http.StatusForbidden, defaults},
		{"nothing chosen", RoleOwner, orgs.DERPSettings{}, http.StatusBadRequest, defaults},
		{"invalid IPv4", RoleAdmin, orgs.DERPSettings{Servers: []orgs.DERPServer{{HostName: "derp.example.com", IPv4: "nope"}}}, http.StatusBadRequest, defaults},
		{
			"admin", RoleAdmin,
			orgs.DERPSettings{Ownscale: true, Servers: []orgs.DERPServer{{HostName: "derp.example.com", IPv6: "2001:db8::1"}}},
			http.StatusOK,
			orgs.DERPSettings{Ownscale: true, Servers: []orgs.DERPServer{{HostName: "derp.example.com", IPv6: "2001:db8::1"}}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _, users := newOrgTestHandlers(t, tt.role)
			ctx := userContext(t, users[0])

			_, err := h.updateDERPSettings(ctx, &struct{ Body orgs.DERPSettings }{tt.in})
			if got := statusOf(t, err); got != tt.wantStatus {
				t.Fatalf("status = %d, want %d (%v)", got, tt.wantStatus, err)
			}

			out, err := h.getDNSSettings(ctx, &struct{}{})
			if err != nil {
				t.Fatalf("getDNSSettings: %v", err)
			}
			if !reflect.DeepEqual(out.Body.DERP, tt.want) {
				t.Errorf("derp = %+v, want %+v", out.Body.DERP, tt.want)
			}
		})
	}
}

func TestServeBuiltinDERPMap(t *testing.T) {
	h, _ := newTestHandlers(t)
	rec := httptest.NewRecorder()
	h.ServeBuiltinDERPMap(rec, httptest.NewRequest(http.MethodGet, orgs.BuiltinDERPMapPath, nil))

	var dm tailcfg.DERPMap
	if err := json.Unmarshal(rec.Body.Bytes(), &dm); err != nil {
		t.Fatalf("unmarshal: %v, body=%s", err, rec.Body.String())
	}
	if !reflect.DeepEqual(&dm, orgs.BuiltinDERPMap()) {
		t.Errorf("served map = %s, want orgs.BuiltinDERPMap()", rec.Body.String())
	}
}
