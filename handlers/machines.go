package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/funnelproxy"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/tailscale/hujson"
	"tailscale.com/util/dnsname"
)

// matchesFilters reports whether m satisfies the optional q (case
// insensitive substring match against name, given name, IPs, or tags), user
// (exact match against the owning HeadscaleUser's name), and status
// ("online"/"offline"/"expired") filters.
func matchesFilters(m hscl.Node, q, userFilter, status string) bool {
	if q != "" {
		q = strings.ToLower(q)
		matches := func(s string) bool {
			return strings.Contains(strings.ToLower(s), q)
		}
		if !matches(m.Name) && !matches(m.GivenName) &&
			!slices.ContainsFunc(m.IPAddresses, matches) && !slices.ContainsFunc(m.Tags, matches) {
			return false
		}
	}
	if userFilter != "" {
		if m.User == nil || m.User.Name != userFilter {
			return false
		}
	}
	if status != "" {
		expired := m.Expired
		switch status {
		case "online":
			if !m.Online || expired {
				return false
			}
		case "offline":
			if m.Online || expired {
				return false
			}
		case "expired":
			if !expired {
				return false
			}
		}
	}
	return true
}

// withoutFunnelUser drops the reserved funnel user, which isn't a member.
func withoutFunnelUser(users []hscl.User) []hscl.User {
	return slices.DeleteFunc(users, func(u hscl.User) bool {
		return funnelproxy.IsAgentUser(&u)
	})
}

type machineResponse struct {
	hscl.Node
	Internal bool `json:"internal"`
	// SSHNode reports whether the machine is a browser SSH session's node.
	SSHNode bool `json:"sshNode"`
	// CanEdit reports whether the caller may manage this machine.
	CanEdit bool `json:"canEdit"`
}

func toMachineResponse(n hscl.Node, caller *sqlcgen.User) machineResponse {
	return machineResponse{
		Node:     n,
		Internal: funnelproxy.IsAgentUser(n.User),
		SSHNode:  isBrowserSSHNode(n),
		CanEdit: caller != nil &&
			(isManager(caller.Role) || n.User != nil && ownsHeadscaleUser(caller, n.User.ID)),
	}
}

// ListMachines handles GET /api/machines. It returns every machine
// (headscale node) for the caller's organization, applying the optional
// q/user/status query-string filters, plus the headscale users and the
// members the caller may register machines for.
func (h *Handlers) ListMachines(w http.ResponseWriter, r *http.Request) {
	client, _ := headscaleClientFromContext(r)
	caller, _ := auth.UserFromContext(r.Context())

	assignable, err := h.assignableUsers(r.Context(), caller)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	nodes, err := client.ListNodes(r.Context())
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	users, err := client.ListUsers(r.Context())
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	users = withoutFunnelUser(users)

	q := r.URL.Query().Get("q")
	userFilter := r.URL.Query().Get("user")
	status := r.URL.Query().Get("status")

	filtered := make([]machineResponse, 0, len(nodes))
	for _, n := range nodes {
		if matchesFilters(n, q, userFilter, status) {
			filtered = append(filtered, toMachineResponse(n, caller))
		}
	}

	h.writeJSON(w, http.StatusOK, map[string]any{
		"machines":        filtered,
		"users":           users,
		"assignableUsers": assignable,
		"total":           len(nodes),
		"canManage":       caller != nil && isManager(caller.Role),
	})
}

// RegisterMachine handles POST /api/machines/register. It registers a
// machine that's waiting at its interactive registration key/URL (i.e.
// ran `tailscale up --login-server=...`) to the member memberId. Members
// may only register machines for themselves. RequireHeadscaleClient guarantees
// the client is reachable.
func (h *Handlers) RegisterMachine(w http.ResponseWriter, r *http.Request) {
	client, org := headscaleClientFromContext(r)

	var req struct {
		MemberID string `json:"memberId"`
		Key      string `json:"key"`
	}
	if !h.decodeJSONBody(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.MemberID) == "" {
		h.writeError(w, http.StatusBadRequest, "memberId is required")
		return
	}
	key, err := hscl.NormalizeRegistrationKey(req.Key)
	if err != nil {
		h.writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if caller, _ := auth.UserFromContext(r.Context()); !canAssignTo(caller, req.MemberID) {
		h.writeError(w, http.StatusForbidden, "you can only register devices for yourself")
		return
	}
	hsUser, ok := h.requireMemberHeadscaleUser(w, r, client, org, req.MemberID)
	if !ok {
		return
	}

	node, err := client.RegisterNode(r.Context(), hsUser.ID, key)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]any{"machine": node})
}

// requireMemberHeadscaleUser is memberHeadscaleUser, writing the error
// response and returning false on failure.
func (h *Handlers) requireMemberHeadscaleUser(w http.ResponseWriter, r *http.Request, client *hscl.Client, org sqlcgen.Organization, memberID string) (hscl.User, bool) {
	hsUser, err := h.memberHeadscaleUser(r.Context(), client, org, memberID)
	if errors.Is(err, errMemberNotFound) {
		h.writeError(w, http.StatusNotFound, "member not found")
		return hscl.User{}, false
	}
	if errors.Is(err, errMemberSuspended) {
		h.writeError(w, http.StatusConflict, "this member is suspended")
		return hscl.User{}, false
	}
	if err != nil {
		h.serverError(w, r, err)
		return hscl.User{}, false
	}
	return hsUser, true
}

// machineIDAndClient extracts the {id} path value and the caller's
// organization's headscale client (attached by requireHeadscaleClient).
func (h *Handlers) machineIDAndClient(r *http.Request) (client *hscl.Client, id string) {
	client, _ = headscaleClientFromContext(r)
	return client, r.PathValue("id")
}

// decodeJSONBody decodes r's JSON body into v, writing a 400 (or 413 for an
// oversized body) response and returning false on failure.
func (h *Handlers) decodeJSONBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			h.writeError(w, http.StatusRequestEntityTooLarge, "request body too large")
			return false
		}
		h.writeError(w, http.StatusBadRequest, "invalid request body")
		return false
	}
	return true
}

func (h *Handlers) decodeJSONBodyOptional(r *http.Request, v any) error {
	if r.Body == nil {
		return nil
	}
	err := json.NewDecoder(r.Body).Decode(v)
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

// deviceError writes the response for a failed operation on a device.
func (h *Handlers) deviceError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, hscl.ErrNotFound):
		h.writeError(w, http.StatusNotFound, "device not found")
	case errors.Is(err, hscl.ErrNameTaken):
		h.writeError(w, http.StatusConflict, "another device already has this name")
	default:
		h.serverError(w, r, err)
	}
}

// RenameMachine handles POST /api/machines/{id}/rename.
func (h *Handlers) RenameMachine(w http.ResponseWriter, r *http.Request) {
	client, id := h.machineIDAndClient(r)
	if !h.requireNodeAccess(w, r, client, id) {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if !h.decodeJSONBody(w, r, &req) {
		return
	}
	if strings.TrimSpace(req.Name) == "" {
		h.writeError(w, http.StatusBadRequest, "name is required")
		return
	}
	// Headscale lowercases the name and rejects anything but a DNS label.
	if err := dnsname.ValidLabel(strings.ToLower(req.Name)); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid device name: "+err.Error())
		return
	}
	if err := client.RenameNode(r.Context(), id, req.Name); err != nil {
		h.deviceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// normalizeTags trims, lower-cases, prepends the required "tag:" prefix if
// missing, drops empties, and de-duplicates.
// TODO: could this use a typed struct? What about any comments in the file?
func normalizeTags(tags []string) []string {
	seen := make(map[string]bool, len(tags))
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" {
			continue
		}
		if !strings.HasPrefix(t, "tag:") {
			t = "tag:" + t
		}
		if seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// ensureTagOwners adds any of tags not already declared as a "tagOwners" key
// to org's ACL policy.
func (h *Handlers) ensureTagOwners(ctx context.Context, org sqlcgen.Organization, client *hscl.Client, tags []string) error {
	return h.orgs.EditPolicy(ctx, org, func(policy string) (string, error) {
		return addTagOwners(ctx, client, policy, tags)
	})
}

// addTagOwners returns policy with owners for tags. It edits the policy's
// HuJSON AST.
func addTagOwners(ctx context.Context, client *hscl.Client, policy string, tags []string) (string, error) {
	root, err := hujson.Parse([]byte(policy))
	if err != nil {
		return "", err
	}

	existing := map[string]bool{}
	tagOwnersExists := false
	if tagOwners := root.Find("/tagOwners"); tagOwners != nil {
		tagOwnersExists = true
		if obj, ok := tagOwners.Value.(*hujson.Object); ok {
			for _, m := range obj.Members {
				if name, ok := m.Name.Value.(hujson.Literal); ok {
					existing[name.String()] = true
				}
			}
		}
	}

	missing := make([]string, 0, len(tags))
	for _, tag := range tags {
		if !existing[tag] {
			missing = append(missing, tag)
		}
	}
	if len(missing) == 0 {
		return policy, nil
	}

	users, err := client.ListUsers(ctx)
	if err != nil {
		return "", err
	}
	// headscale's ACL policy requires bare (domain-less) usernames to be
	// written with a trailing "@" (e.g. "alice@"), stripped again before
	// matching against the user's Name/Email.
	owners := make([]string, 0, len(users))
	for _, u := range users {
		if u.Name != "" {
			owners = append(owners, u.Name+"@")
		}
	}
	if len(owners) == 0 {
		return "", errors.New("no headscale users available to own new tags")
	}

	type patchOp struct {
		Op    string `json:"op"`
		Path  string `json:"path"`
		Value any    `json:"value,omitempty"`
	}
	var ops []patchOp
	if !tagOwnersExists {
		ops = append(ops, patchOp{Op: "add", Path: "/tagOwners", Value: map[string]any{}})
	}
	for _, tag := range missing {
		ops = append(ops, patchOp{Op: "add", Path: "/tagOwners/" + jsonPointerEscape(tag), Value: owners})
	}

	patch, err := json.Marshal(ops)
	if err != nil {
		return "", err
	}
	if err := root.Patch(patch); err != nil {
		return "", err
	}
	root.Format()

	return root.String(), nil
}

// jsonPointerEscape escapes s for use as a single JSON Pointer (RFC 6901)
// reference token.
func jsonPointerEscape(s string) string {
	s = strings.ReplaceAll(s, "~", "~0")
	return strings.ReplaceAll(s, "/", "~1")
}

// SetMachineTags handles POST /api/machines/{id}/tags.
func (h *Handlers) SetMachineTags(w http.ResponseWriter, r *http.Request) {
	// Tagging can add tagOwners to the ACL policy.
	if !h.requireManager(w, r, "only owners and admins can tag machines") {
		return
	}
	client, id := h.machineIDAndClient(r)
	_, org := headscaleClientFromContext(r)
	var req struct {
		Tags []string `json:"tags"`
	}
	if !h.decodeJSONBody(w, r, &req) {
		return
	}
	tags := normalizeTags(req.Tags)
	if len(tags) > 0 {
		if err := h.ensureTagOwners(r.Context(), org, client, tags); err != nil {
			h.writeError(w, http.StatusBadRequest, "failed to update ACL policy for new tags: "+err.Error())
			return
		}
	}
	if err := client.SetTags(r.Context(), id, tags); err != nil {
		h.writeError(w, http.StatusBadRequest, "headscale rejected tags: "+err.Error())
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// SetMachineRoutes handles POST /api/machines/{id}/routes.
func (h *Handlers) SetMachineRoutes(w http.ResponseWriter, r *http.Request) {
	// Approving routes exposes networks to the whole tailnet.
	if !h.requireManager(w, r, "only owners and admins can approve routes") {
		return
	}
	client, id := h.machineIDAndClient(r)
	var req struct {
		Routes []string `json:"routes"`
	}
	if !h.decodeJSONBody(w, r, &req) {
		return
	}
	if err := client.SetApprovedRoutes(r.Context(), id, req.Routes); err != nil {
		h.deviceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// ExpireMachine handles POST /api/machines/{id}/expire. The optional body
// selects the mode: "now" (default) expires the key, "disable" makes it never
// expire, and "enable" sets "expiry" (RFC 3339, in the future) as its expiry.
func (h *Handlers) ExpireMachine(w http.ResponseWriter, r *http.Request) {
	client, id := h.machineIDAndClient(r)
	if !h.requireNodeAccess(w, r, client, id) {
		return
	}
	var req struct {
		Mode   string    `json:"mode"`
		Expiry time.Time `json:"expiry"`
	}
	if err := h.decodeJSONBodyOptional(r, &req); err != nil {
		h.writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.Mode == "disable" || req.Mode == "enable" {
		suspended, err := h.ownedBySuspended(r, client, id)
		if err != nil {
			h.deviceError(w, r, err)
			return
		}
		if suspended {
			h.writeError(w, http.StatusConflict, "this device's owner is suspended")
			return
		}
	}
	var err error
	switch req.Mode {
	case "", "now":
		err = client.ExpireNode(r.Context(), id)
	case "disable":
		err = client.DisableNodeExpiry(r.Context(), id)
	case "enable":
		if !req.Expiry.After(time.Now()) {
			h.writeError(w, http.StatusBadRequest, "expiry must be in the future")
			return
		}
		err = client.SetNodeExpiry(r.Context(), id, req.Expiry)
	default:
		h.writeError(w, http.StatusBadRequest, "mode must be now, disable or enable")
		return
	}
	if err != nil {
		h.deviceError(w, r, err)
		return
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// DeleteMachine handles DELETE /api/machines/{id}. If the machine is a funnel,
// this also deletes every funnel route for the org.
func (h *Handlers) DeleteMachine(w http.ResponseWriter, r *http.Request) {
	client, id := h.machineIDAndClient(r)
	if !h.requireNodeAccess(w, r, client, id) {
		return
	}

	isFunnelMachine, err := h.isFunnelMachine(r.Context(), client, id)
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	var org sqlcgen.Organization
	if isFunnelMachine {
		var ok bool
		if _, org, r, ok = h.callerAndOrg(w, r); !ok {
			return
		}
		if err := h.queries.DeleteFunnelRoutesByOrg(r.Context(), org.ID); err != nil {
			h.serverError(w, r, err)
			return
		}
	}

	if err := client.DeleteNode(r.Context(), id); err != nil {
		h.deviceError(w, r, err)
		return
	}
	if isFunnelMachine {
		if err := h.funnel.Forget(org.Subdomain); err != nil {
			h.serverError(w, r, err)
			return
		}
	}
	h.writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (h *Handlers) isFunnelMachine(ctx context.Context, client *hscl.Client, nodeID string) (bool, error) {
	node, err := client.GetNode(ctx, nodeID)
	if errors.Is(err, hscl.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return funnelproxy.IsAgentUser(node.User), nil
}

// GetMachineByIP handles GET /api/machines/by-ip/{ip}. It looks the machine
// up by one of its Tailscale addresses, as the machine page's URL does.
func (h *Handlers) GetMachineByIP(w http.ResponseWriter, r *http.Request) {
	client, org := headscaleClientFromContext(r)
	caller, _ := auth.UserFromContext(r.Context())

	nodes, err := client.ListNodes(r.Context())
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	ip := r.PathValue("ip")
	i := slices.IndexFunc(nodes, func(n hscl.Node) bool { return slices.Contains(n.IPAddresses, ip) })
	if i < 0 {
		h.writeError(w, http.StatusNotFound, "device not found")
		return
	}
	node := nodes[i]

	info, err := client.GetDeviceInfo(r.Context(), node.ID)
	if err != nil && !errors.Is(err, hscl.ErrNotFound) {
		h.serverError(w, r, err)
		return
	}
	dns, err := h.orgs.ForOrg(org).GetDNSSettings(r.Context())
	if err != nil {
		h.serverError(w, r, err)
		return
	}
	// The full name only resolves when MagicDNS is on.
	fullDomain := ""
	if dns.MagicDNS && dns.BaseDomain != "" {
		fullDomain = node.GivenName + "." + dns.BaseDomain
	}

	h.writeJSON(w, http.StatusOK, map[string]any{
		"machine":    toMachineResponse(node, caller),
		"deviceInfo": info,
		"fullDomain": fullDomain,
		"canManage":  caller != nil && isManager(caller.Role),
	})
}
