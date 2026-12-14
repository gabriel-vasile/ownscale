package handlers

import (
	"context"
	"encoding/json"
	"errors"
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
// insensitive substring match against name/givenName/IP addresses), user
// (exact match against the owning HeadscaleUser's name), and status
// ("online"/"offline"/"expired") filters.
func matchesFilters(m hscl.Node, q, userFilter, status string) bool {
	if q != "" {
		q = strings.ToLower(q)
		matched := strings.Contains(strings.ToLower(m.Name), q) ||
			strings.Contains(strings.ToLower(m.GivenName), q)
		for _, ip := range m.IPAddresses {
			if strings.Contains(strings.ToLower(ip), q) {
				matched = true
				break
			}
		}
		if !matched {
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
	// CanEdit reports whether the caller may manage this machine.
	CanEdit bool `json:"canEdit"`
}

func toMachineResponse(n hscl.Node, caller *sqlcgen.User) machineResponse {
	return machineResponse{
		Node:     n,
		Internal: funnelproxy.IsAgentUser(n.User),
		CanEdit: caller != nil &&
			(isManager(caller.Role) || n.User != nil && ownsHeadscaleUser(caller, n.User.ID)),
	}
}

// machines is the organization's machines as the caller sees them.
type machines struct {
	Machines []machineResponse `json:"machines" nullable:"false"`
	// Users are the headscale users, for filtering.
	Users []hscl.User `json:"users" nullable:"false"`
	// AssignableUsers are the members the caller may register machines for.
	AssignableUsers []assignableUser `json:"assignableUsers" nullable:"false"`
	// Total counts the machines before filtering.
	Total     int  `json:"total"`
	CanManage bool `json:"canManage"`
}

type machinesOutput struct{ Body machines }

type listMachinesInput struct {
	Q      string `query:"q" doc:"Matches a machine's names and addresses, ignoring case."`
	User   string `query:"user" doc:"The name of the machines' headscale user."`
	Status string `query:"status" enum:"online,offline,expired" doc:"Only machines in this state."`
}

// listMachines returns every machine (headscale node) of the caller's
// organization that matches the filters.
func (h *Handlers) listMachines(ctx context.Context, in *listMachinesInput) (*machinesOutput, error) {
	client, _ := headscaleFromContext(ctx)
	caller, _ := auth.UserFromContext(ctx)

	assignable, err := h.assignableUsers(ctx, caller)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	nodes, err := client.ListNodes(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	users, err := client.ListUsers(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}

	filtered := make([]machineResponse, 0, len(nodes))
	for _, n := range nodes {
		if matchesFilters(n, in.Q, in.User, in.Status) {
			filtered = append(filtered, toMachineResponse(n, caller))
		}
	}
	return &machinesOutput{Body: machines{
		Machines:        filtered,
		Users:           withoutFunnelUser(users),
		AssignableUsers: assignable,
		Total:           len(nodes),
		CanManage:       caller != nil && isManager(caller.Role),
	}}, nil
}

type registerMachineInput struct {
	Body struct {
		MemberID string `json:"memberId" minLength:"1"`
		// Key is the registration key or URL `tailscale up` printed.
		Key string `json:"key"`
	}
}

// registeredMachine is a machine that was just registered.
type registeredMachine struct {
	Machine hscl.Node `json:"machine"`
}

type registeredMachineOutput struct{ Body registeredMachine }

// registerMachine registers a machine waiting at its interactive
// registration key to a member. Members may only register machines for
// themselves.
func (h *Handlers) registerMachine(ctx context.Context, in *registerMachineInput) (*registeredMachineOutput, error) {
	client, org := headscaleFromContext(ctx)
	req := in.Body
	key, err := hscl.NormalizeRegistrationKey(req.Key)
	if err != nil {
		return nil, errorf(http.StatusBadRequest, "%s", err.Error())
	}
	if caller, _ := auth.UserFromContext(ctx); !canAssignTo(caller, req.MemberID) {
		return nil, errorf(http.StatusForbidden, "you can only register devices for yourself")
	}
	hsUser, err := h.memberHSUser(ctx, client, org, req.MemberID)
	if err != nil {
		return nil, err
	}
	node, err := client.RegisterNode(ctx, hsUser.ID, key)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	return &registeredMachineOutput{Body: registeredMachine{Machine: node}}, nil
}

// memberHSUser is memberHeadscaleUser, answering 404 for an unknown member.
func (h *Handlers) memberHSUser(ctx context.Context, client *hscl.Client, org sqlcgen.Organization, memberID string) (hscl.User, error) {
	hsUser, err := h.memberHeadscaleUser(ctx, client, org, memberID)
	if errors.Is(err, errMemberNotFound) {
		return hscl.User{}, errorf(http.StatusNotFound, "member not found")
	}
	if err != nil {
		return hscl.User{}, h.internalError(ctx, err)
	}
	return hsUser, nil
}

// deviceError answers 404 for a missing device and 500 for any other
// failure.
func (h *Handlers) deviceError(ctx context.Context, err error) error {
	if errors.Is(err, hscl.ErrNotFound) {
		return errorf(http.StatusNotFound, "device not found")
	}
	return h.internalError(ctx, err)
}

type renameMachineInput struct {
	ID   string `path:"id"`
	Body struct {
		Name string `json:"name"`
	}
}

func (h *Handlers) renameMachine(ctx context.Context, in *renameMachineInput) (*okOutput, error) {
	client, _ := headscaleFromContext(ctx)
	if err := h.nodeAccess(ctx, client, in.ID); err != nil {
		return nil, err
	}
	name := in.Body.Name
	if strings.TrimSpace(name) == "" {
		return nil, errorf(http.StatusBadRequest, "name is required")
	}
	// Headscale lowercases the name and rejects anything but a DNS label.
	if err := dnsname.ValidLabel(strings.ToLower(name)); err != nil {
		return nil, errorf(http.StatusBadRequest, "invalid device name: %s", err.Error())
	}
	if err := client.RenameNode(ctx, in.ID, name); err != nil {
		return nil, h.deviceError(ctx, err)
	}
	return okResult, nil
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

// ensureTagOwners fetches client's ACL policy and adds any of tags not
// already declared as a "tagOwners" key. It edits the policy's HuJSON AST.
func ensureTagOwners(ctx context.Context, client *hscl.Client, tags []string) (err error) {
	content, err := client.GetPolicy(ctx)
	if err != nil {
		return err
	}

	root, err := hujson.Parse([]byte(content))
	if err != nil {
		return err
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
		return nil
	}

	users, err := client.ListUsers(ctx)
	if err != nil {
		return err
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
		return errors.New("no headscale users available to own new tags")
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
		return err
	}
	if err := root.Patch(patch); err != nil {
		return err
	}
	root.Format()

	return client.SetPolicy(ctx, root.String())
}

// jsonPointerEscape escapes s for use as a single JSON Pointer (RFC 6901)
// reference token.
func jsonPointerEscape(s string) string {
	s = strings.ReplaceAll(s, "~", "~0")
	return strings.ReplaceAll(s, "/", "~1")
}

type setMachineTagsInput struct {
	ID   string `path:"id"`
	Body struct {
		Tags []string `json:"tags"`
	}
}

// setMachineTags replaces a machine's tags, adding owners to the ACL policy
// for new ones, so only managers may.
func (h *Handlers) setMachineTags(ctx context.Context, in *setMachineTagsInput) (*okOutput, error) {
	if err := requireManager(ctx, "only owners and admins can tag machines"); err != nil {
		return nil, err
	}
	client, _ := headscaleFromContext(ctx)
	tags := normalizeTags(in.Body.Tags)
	if len(tags) > 0 {
		if err := ensureTagOwners(ctx, client, tags); err != nil {
			return nil, errorf(http.StatusBadRequest, "failed to update ACL policy for new tags: %s", err.Error())
		}
	}
	if err := client.SetTags(ctx, in.ID, tags); err != nil {
		return nil, errorf(http.StatusBadRequest, "headscale rejected tags: %s", err.Error())
	}
	return okResult, nil
}

type setMachineRoutesInput struct {
	ID   string `path:"id"`
	Body struct {
		Routes []string `json:"routes"`
	}
}

// setMachineRoutes approves a machine's routes, which exposes networks to
// the whole tailnet, so only managers may.
func (h *Handlers) setMachineRoutes(ctx context.Context, in *setMachineRoutesInput) (*okOutput, error) {
	if err := requireManager(ctx, "only owners and admins can approve routes"); err != nil {
		return nil, err
	}
	client, _ := headscaleFromContext(ctx)
	if err := client.SetApprovedRoutes(ctx, in.ID, in.Body.Routes); err != nil {
		return nil, h.deviceError(ctx, err)
	}
	return okResult, nil
}

type expireMachineInput struct {
	ID string `path:"id"`
	// Body is optional: without it, the machine's key expires now.
	Body *struct {
		Mode string `json:"mode,omitempty" enum:"now,disable,enable" doc:"now expires the key, disable makes it never expire, enable sets expiry as its expiry."`
		// Expiry is the new expiry for mode enable, in the future.
		Expiry time.Time `json:"expiry,omitzero"`
	}
}

func (h *Handlers) expireMachine(ctx context.Context, in *expireMachineInput) (*okOutput, error) {
	client, _ := headscaleFromContext(ctx)
	if err := h.nodeAccess(ctx, client, in.ID); err != nil {
		return nil, err
	}
	mode, expiry := "", time.Time{}
	if in.Body != nil {
		mode, expiry = in.Body.Mode, in.Body.Expiry
	}
	var err error
	switch mode {
	case "", "now":
		err = client.ExpireNode(ctx, in.ID)
	case "disable":
		err = client.DisableNodeExpiry(ctx, in.ID)
	case "enable":
		if !expiry.After(time.Now()) {
			return nil, errorf(http.StatusBadRequest, "expiry must be in the future")
		}
		err = client.SetNodeExpiry(ctx, in.ID, expiry)
	default:
		return nil, errorf(http.StatusBadRequest, "mode must be now, disable or enable")
	}
	if err != nil {
		return nil, h.deviceError(ctx, err)
	}
	return okResult, nil
}

// deleteMachine deletes a machine. Deleting the funnel machine also deletes
// every funnel route of the organization.
func (h *Handlers) deleteMachine(ctx context.Context, in *idInput) (*okOutput, error) {
	client, _ := headscaleFromContext(ctx)
	if err := h.nodeAccess(ctx, client, in.ID); err != nil {
		return nil, err
	}
	isFunnelMachine, err := h.isFunnelMachine(ctx, client, in.ID)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	var org sqlcgen.Organization
	if isFunnelMachine {
		if ctx, _, org, err = h.caller(ctx); err != nil {
			return nil, err
		}
		if err := h.queries.DeleteFunnelRoutesByOrg(ctx, org.ID); err != nil {
			return nil, h.internalError(ctx, err)
		}
	}
	if err := client.DeleteNode(ctx, in.ID); err != nil {
		return nil, h.deviceError(ctx, err)
	}
	if isFunnelMachine {
		if err := h.funnel.Forget(org.Subdomain); err != nil {
			return nil, h.internalError(ctx, err)
		}
	}
	return okResult, nil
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

// machineDetail is a machine and what the caller may do with it.
type machineDetail struct {
	Machine    machineResponse `json:"machine"`
	DeviceInfo hscl.DeviceInfo `json:"deviceInfo"`
	// FullDomain is empty when MagicDNS is off.
	FullDomain string `json:"fullDomain"`
	// CanManage reports whether the caller may change the machine's tags
	// and routes.
	CanManage bool `json:"canManage"`
}

type machineDetailOutput struct{ Body machineDetail }

type machineByIPInput struct {
	IP string `path:"ip"`
}

// getMachineByIP looks a machine up by one of its Tailscale addresses, as
// the machine page's URL does.
func (h *Handlers) getMachineByIP(ctx context.Context, in *machineByIPInput) (*machineDetailOutput, error) {
	client, org := headscaleFromContext(ctx)
	caller, _ := auth.UserFromContext(ctx)

	nodes, err := client.ListNodes(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	i := slices.IndexFunc(nodes, func(n hscl.Node) bool { return slices.Contains(n.IPAddresses, in.IP) })
	if i < 0 {
		return nil, errorf(http.StatusNotFound, "device not found")
	}
	node := nodes[i]

	info, err := client.GetDeviceInfo(ctx, node.ID)
	if err != nil && !errors.Is(err, hscl.ErrNotFound) {
		return nil, h.internalError(ctx, err)
	}
	dns, err := h.orgs.ForOrg(org).GetDNSSettings(ctx)
	if err != nil {
		return nil, h.internalError(ctx, err)
	}
	// The full name only resolves when MagicDNS is on.
	fullDomain := ""
	if dns.MagicDNS && dns.BaseDomain != "" {
		fullDomain = node.GivenName + "." + dns.BaseDomain
	}
	return &machineDetailOutput{Body: machineDetail{
		Machine:    toMachineResponse(node, caller),
		DeviceInfo: info,
		FullDomain: fullDomain,
		CanManage:  caller != nil && isManager(caller.Role),
	}}, nil
}
