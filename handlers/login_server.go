package handlers

import (
	"errors"
	"net/http"
	"strings"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// loginServerResponse is the JSON shape of GET /api/login-server.
type loginServerResponse struct {
	LoginServer string `json:"loginServer"`
	Subdomain   string `json:"subdomain"`
	BaseDomain  string `json:"baseDomain"`
	HasMachines bool   `json:"hasMachines"`
	// Renamed tells whether the login server was ever changed.
	Renamed bool `json:"renamed"`
	// Reason tells why the login server can't change, "" if it can.
	Reason string `json:"reason"`
	// PreAuthKeys counts usable pre-auth keys, which work with either login
	// server but may sit in scripts that use the old one.
	PreAuthKeys int `json:"preAuthKeys"`
}

// GetLoginServer handles GET /api/login-server: the organization's login
// server and whether the caller can change it now.
func (h *Handlers) GetLoginServer(w http.ResponseWriter, r *http.Request) {
	client, org := headscaleClientFromContext(r)
	caller, ok := auth.UserFromContext(r.Context())
	if !ok {
		h.writeError(w, http.StatusUnauthorized, "unauthenticated")
		return
	}
	nodes, err := client.ListNodes(r.Context())
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	keys, err := client.ListPreAuthKeys(r.Context())
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	resp := loginServerResponse{
		LoginServer: "https://" + org.Subdomain + "." + h.baseDomain,
		Subdomain:   org.Subdomain,
		BaseDomain:  h.baseDomain,
		PreAuthKeys: countUsableKeys(keys),
		HasMachines: len(nodes) > 0,
		Renamed:     org.SubdomainChanges > 0,
	}
	switch {
	case resp.HasMachines:
		resp.Reason = orgs.ErrHasMachines.Error()
	case org.SubdomainChanges >= orgs.MaxSubdomainChanges:
		resp.Reason = orgs.ErrRenameLimit.Error()
	case !isManager(caller.Role):
		resp.Reason = "only owners and admins can change the login server"
	}
	h.writeJSON(w, http.StatusOK, resp)
}

// countUsableKeys counts the keys that can still register a machine.
func countUsableKeys(keys []hscl.PreAuthKey) int {
	n := 0
	for _, k := range keys {
		if !k.Revoked && !k.Expired && (k.Reusable || !k.Used) {
			n++
		}
	}
	return n
}

// UpdateLoginServer handles PUT /api/login-server. Managers only. It
// changes the organization's subdomain while its tailnet has no machines.
func (h *Handlers) UpdateLoginServer(w http.ResponseWriter, r *http.Request) {
	caller, org, r, ok := h.callerAndOrg(w, r)
	if !ok {
		return
	}
	if !isManager(caller.Role) {
		h.writeError(w, http.StatusForbidden, "only owners and admins can change the login server")
		return
	}
	var body struct {
		Subdomain string `json:"subdomain"`
	}
	if !h.decodeJSONBody(w, r, &body) {
		return
	}
	sub := strings.ToLower(strings.TrimSpace(body.Subdomain))
	err := h.orgs.ForOrg(org).Rename(r.Context(), sub)
	if invalid, ok := errors.AsType[*orgs.InvalidSubdomainError](err); ok {
		h.writeError(w, http.StatusBadRequest, invalid.Reason)
		return
	}
	for _, e := range []error{orgs.ErrHasMachines, orgs.ErrRenameLimit, orgs.ErrSubdomainTaken} {
		if errors.Is(err, e) {
			h.writeError(w, http.StatusConflict, e.Error())
			return
		}
	}
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]string{"loginServer": "https://" + sub + "." + h.baseDomain})
}
