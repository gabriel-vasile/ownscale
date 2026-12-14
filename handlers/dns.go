package handlers

import (
	"context"
	"errors"
	"net/http"

	"github.com/gabriel-vasile/ownscale/orgs"
)

// dnsSettings is an organization's DNS and DERP settings, as the caller
// sees them.
type dnsSettings struct {
	DNS       orgs.DNSConfig    `json:"dns"`
	DERP      orgs.DERPSettings `json:"derp"`
	CanManage bool              `json:"canManage"`
	// HTTPSCertificates reports whether the server can issue node
	// certificates; they also need Magic DNS.
	HTTPSCertificates bool  `json:"httpsCertificates"`
	CertsThisWeek     int64 `json:"certsThisWeek"`
	CertsPerWeek      int   `json:"certsPerWeek"`
}

type dnsSettingsOutput struct{ Body dnsSettings }

func (h *Handlers) getDNSSettings(ctx context.Context, _ *struct{}) (*dnsSettingsOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	dns, err := h.orgs.ForOrg(org).GetDNSSettings(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	certs, err := h.orgs.ForOrg(org).NewCertsThisWeek(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	derp, err := h.orgs.ForOrg(org).GetDERPSettings(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	return &dnsSettingsOutput{Body: dnsSettings{
		DNS:               dns,
		DERP:              derp,
		CanManage:         isManager(caller.Role),
		HTTPSCertificates: h.orgs.CertsEnabled(),
		CertsThisWeek:     certs,
		CertsPerWeek:      h.orgs.CertsPerOrgPerWeek(),
	}}, nil
}

// invalidConfig answers 400 for an orgs.InvalidConfigError, 500 for any
// other err.
func (h *Handlers) invalidConfig(ctx context.Context, err error) error {
	if invalid, ok := errors.AsType[*orgs.InvalidConfigError](err); ok {
		return errorf(http.StatusBadRequest, "%s", invalid.Error())
	}
	return h.internalError(ctx, err)
}

func (h *Handlers) updateDNSSettings(ctx context.Context, in *struct{ Body orgs.DNSConfig }) (*okOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can edit DNS settings")
	}
	err = h.orgs.ForOrg(org).SetDNSSettings(ctx, in.Body)
	// Because headscale got restarted, funnel machine keeps connections to the old one.
	h.funnel.Evict(org.Subdomain)
	if err != nil {
		return nil, h.invalidConfig(ctx, err)
	}
	return okResult, nil
}

func (h *Handlers) updateDERPSettings(ctx context.Context, in *struct{ Body orgs.DERPSettings }) (*okOutput, error) {
	ctx, caller, org, err := h.caller(ctx)
	if err != nil {
		return nil, err
	}
	if !isManager(caller.Role) {
		return nil, errorf(http.StatusForbidden, "only owners and admins can edit DERP settings")
	}
	if err := h.orgs.ForOrg(org).SetDERPSettings(ctx, in.Body); err != nil {
		return nil, h.invalidConfig(ctx, err)
	}
	return okResult, nil
}

// ServeBuiltinDERPMap serves orgs.BuiltinDERPMap for Tailscale clients and
// other control servers.
func (h *Handlers) ServeBuiltinDERPMap(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=300")
	h.writeJSON(w, http.StatusOK, orgs.BuiltinDERPMap())
}
