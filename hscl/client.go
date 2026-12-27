// Package hscl wraps headscale's own generated API v0 client
// (github.com/juanfont/headscale/gen/client/headscale/v0), which ships with
// the headscale module, so it always matches the server ownscale embeds.
package hscl

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/oapi-codegen/nullable"

	"github.com/gabriel-vasile/ownscale/derrors"
)

// User is a headscale user (the owner of one or more Nodes), matching
// frontend/src/api.ts's HeadscaleUser interface field-for-field.
type User struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	CreatedAt   string `json:"createdAt"`
	// ProviderID is the user's OIDC identity, empty for users created via the API.
	ProviderID string `json:"-"`
}

// Node is a headscale node/machine.
type Node struct {
	ID          string   `json:"id"`
	MachineKey  string   `json:"machineKey"`
	NodeKey     string   `json:"nodeKey"`
	IPAddresses []string `json:"ipAddresses"`
	Name        string   `json:"name"`
	GivenName   string   `json:"givenName"`
	User        *User    `json:"user"`
	LastSeen    *string  `json:"lastSeen"`
	Expiry      *string  `json:"expiry"`
	// Expired reports whether Expiry has passed by this server's clock, so
	// clients don't compare it with their own, possibly skewed, clock.
	Expired bool `json:"expired"`
	// Approved is false for a paused device: it stays logged in but reaches
	// no peer. See SetNodeApproval.
	Approved        bool     `json:"approved"`
	CreatedAt       string   `json:"createdAt"`
	RegisterMethod  string   `json:"registerMethod"`
	Online          bool     `json:"online"`
	Ephemeral       bool     `json:"ephemeral"`
	Tags            []string `json:"tags"`
	ApprovedRoutes  []string `json:"approvedRoutes"`
	AvailableRoutes []string `json:"availableRoutes"`
	SubnetRoutes    []string `json:"subnetRoutes"`
}

// PreAuthKey is a headscale pre-authentication key, matching
// frontend/src/api.ts's PreAuthKey interface field-for-field. User is nil
// for "tag only" keys (keys not tied to a user, only to ACLTags).
type PreAuthKey struct {
	ID         string   `json:"id"`
	Key        string   `json:"key"`
	User       *User    `json:"user"`
	Reusable   bool     `json:"reusable"`
	Ephemeral  bool     `json:"ephemeral"`
	Used       bool     `json:"used"`
	ACLTags    []string `json:"aclTags"`
	CreatedAt  string   `json:"createdAt"`
	Expiration string   `json:"expiration"`
	// Expired reports whether Expiration has passed by this server's clock,
	// so clients don't compare it with their own, possibly skewed, clock.
	Expired bool `json:"expired"`
	Revoked bool `json:"revoked"`
}

// CreatePreAuthKeyParams are the inputs to Client.CreatePreAuthKey. UserID
// is the owning headscale user's ID, or "" for a tag-only key (ACLTags
// must be non-empty in that case).
type CreatePreAuthKeyParams struct {
	UserID     string
	Reusable   bool
	Ephemeral  bool
	Expiration time.Time
	ACLTags    []string
}

// CreateUserParams are the inputs to Client.CreateUser.
type CreateUserParams struct {
	Name        string `json:"name"`
	Email       string `json:"email"`
	DisplayName string `json:"displayName"`
	PictureURL  string `json:"pictureUrl"`
}

// Client talks to a single organization's headscale management API over
// the instance's unix socket (see orgs.Service.Client).
type Client struct {
	api *clientv0.ClientWithResponses
}

// NewUnix returns a Client that talks to headscale over its local unix
// socket, which needs no API key.
func NewUnix(socketPath string) *Client {
	httpClient := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socketPath)
		},
	}}
	// The URL's host is ignored: every request goes over the socket.
	api, err := clientv0.NewClientWithResponses("http://local/", clientv0.WithHTTPClient(httpClient))
	if err != nil {
		// Only fails for an unparsable server URL, which is a constant.
		panic(err)
	}
	return &Client{api: api}
}

// ErrNotFound is returned for an object this organization's headscale
// instance doesn't have.
var ErrNotFound = errors.New("not found")

// ErrEmailTaken is returned for a user whose email another user already has.
var ErrEmailTaken = errors.New("email taken")

// ErrNameTaken is returned for a name another object of the same kind already
// has.
var ErrNameTaken = errors.New("name taken")

// headscaleError turns the error of a v0 call into one carrying headscale's
// explanation, wrapping ErrNotFound for a missing object, ErrEmailTaken for a
// taken email and ErrNameTaken for a taken name.
func headscaleError(err error) error {
	var re *clientv0.ResponseError
	if !errors.As(err, &re) {
		return err
	}
	msg := "headscale: " + re.Response.Status
	if re.Problem != nil && re.Problem.Detail != "" {
		msg += ": " + re.Problem.Detail
	}
	switch {
	case re.Response.StatusCode == http.StatusNotFound:
		return fmt.Errorf("%s: %w", msg, ErrNotFound)
	case re.Problem != nil && re.Problem.Code == clientv0.ProblemCodeEmailTaken:
		return fmt.Errorf("%s: %w", msg, ErrEmailTaken)
	case re.Problem != nil && re.Problem.Code == clientv0.ProblemCodeNameTaken:
		return fmt.Errorf("%s: %w", msg, ErrNameTaken)
	}
	return errors.New(msg)
}

// result returns the success body of a generated XxxWithResponse call.
func result[T any, R interface{ Result() (*T, error) }](resp R, err error) (*T, error) {
	if err != nil {
		return nil, err
	}
	out, err := resp.Result()
	if err != nil {
		return nil, headscaleError(err)
	}
	return out, nil
}

// noResult is result for an operation that answers no body.
func noResult[R interface{ Err() error }](resp R, err error) error {
	if err != nil {
		return err
	}
	return headscaleError(resp.Err())
}

// convert applies f to each element of in.
func convert[A, B any](in []A, f func(A) B) []B {
	out := make([]B, 0, len(in))
	for _, a := range in {
		out = append(out, f(a))
	}
	return out
}

// ListNodes returns every node (machine) registered on this organization's
// tailnet.
func (c *Client) ListNodes(ctx context.Context) (_ []Node, err error) {
	defer derrors.Wrap(&err, "c.ListNodes()")

	nodes, err := c.api.ListNodesAll(ctx, nil)
	if err != nil {
		return nil, headscaleError(err)
	}
	return convert(nodes, toNode), nil
}

// GetNode returns the node with nodeID, or ErrNotFound if this
// organization's tailnet has no such node.
func (c *Client) GetNode(ctx context.Context, nodeID string) (_ Node, err error) {
	defer derrors.Wrap(&err, "c.GetNode(%q)", nodeID)

	out, err := result(c.api.GetNodeWithResponse(ctx, nodeID))
	if err != nil {
		return Node{}, err
	}
	return toNode(*out), nil
}

// ListUsers returns every user known to this organization's headscale
// instance (the set of possible node owners).
func (c *Client) ListUsers(ctx context.Context) (_ []User, err error) {
	defer derrors.Wrap(&err, "c.ListUsers()")

	users, err := c.api.ListUsersAll(ctx, nil)
	if err != nil {
		return nil, headscaleError(err)
	}
	return convert(users, toUser), nil
}

// CreateUser creates a headscale user from params.
func (c *Client) CreateUser(ctx context.Context, params CreateUserParams) (_ User, err error) {
	defer derrors.Wrap(&err, "c.CreateUser(%q)", params.Name)

	out, err := result(c.api.CreateUserWithResponse(ctx, clientv0.CreateUserJSONRequestBody{
		Name:          params.Name,
		Email:         nonEmpty(params.Email),
		DisplayName:   nonEmpty(params.DisplayName),
		ProfilePicUrl: nonEmpty(params.PictureURL),
	}))
	if err != nil {
		return User{}, err
	}
	return toUser(*out), nil
}

// nonEmpty returns &s, or nil for "": headscale validates every field sent,
// and an empty URL is not a valid one.
func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// RenameUser renames the headscale user identified by id to newName.
func (c *Client) RenameUser(ctx context.Context, id, newName string) (err error) {
	defer derrors.Wrap(&err, "c.RenameUser(%q, %q)", id, newName)

	_, err = result(c.api.UpdateUserWithResponse(ctx, id, clientv0.UpdateUserJSONRequestBody{Name: &newName}))
	return err
}

// DeleteUser permanently removes the headscale user identified by id.
func (c *Client) DeleteUser(ctx context.Context, id string) (err error) {
	defer derrors.Wrap(&err, "c.DeleteUser(%q)", id)

	_, err = result(c.api.DeleteUserWithResponse(ctx, id, nil))
	return err
}

// DeleteUserAndNodes deletes the headscale user identified by id and every
// node it owns. A user that's already gone counts as deleted, so a removal
// that failed partway can be retried.
func (c *Client) DeleteUserAndNodes(ctx context.Context, id string) (err error) {
	defer derrors.Wrap(&err, "c.DeleteUserAndNodes(%q)", id)

	withNodes := true
	_, err = result(c.api.DeleteUserWithResponse(ctx, id, &clientv0.DeleteUserParams{WithNodes: &withNodes}))
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	return err
}

// RegisterNode registers to the user userID a machine pending interactive
// authentication, i.e. one that ran `tailscale up --login-server=...`.
// key is the registration key the machine shows.
func (c *Client) RegisterNode(ctx context.Context, userID, key string) (_ Node, err error) {
	defer derrors.Wrap(&err, "c.RegisterNode(%q)", userID)

	out, err := result(c.api.RegisterAuthRequestWithResponse(ctx, key, clientv0.RegisterAuthRequestJSONRequestBody{UserId: userID}))
	if err != nil {
		return Node{}, err
	}
	return toNode(*out), nil
}

// RenameNode sets nodeID's display name (givenName) to name.
func (c *Client) RenameNode(ctx context.Context, nodeID, name string) (err error) {
	defer derrors.Wrap(&err, "c.RenameNode(%q, %q)", nodeID, name)

	_, err = result(c.api.UpdateNodeWithResponse(ctx, nodeID, nil, clientv0.UpdateNodeJSONRequestBody{Name: &name}))
	return err
}

// SetTags replaces nodeID's ACL tags with tags.
func (c *Client) SetTags(ctx context.Context, nodeID string, tags []string) (err error) {
	defer derrors.Wrap(&err, "c.SetTags(%q, %v)", nodeID, tags)

	_, err = result(c.api.SetNodeTagsWithResponse(ctx, nodeID, nil, clientv0.SetNodeTagsJSONRequestBody{Tags: tags}))
	return err
}

// SetApprovedRoutes replaces the set of subnet/exit routes nodeID is
// approved to serve.
func (c *Client) SetApprovedRoutes(ctx context.Context, nodeID string, routes []string) (err error) {
	defer derrors.Wrap(&err, "c.SetApprovedRoutes(%q, %v)", nodeID, routes)

	if routes == nil {
		routes = []string{} // null is not a list of routes
	}
	_, err = result(c.api.SetNodeRoutesWithResponse(ctx, nodeID, nil, clientv0.SetNodeRoutesJSONRequestBody{Routes: routes}))
	return err
}

// ExpireNode immediately expires nodeID's current session, forcing it to
// re-authenticate.
func (c *Client) ExpireNode(ctx context.Context, nodeID string) (err error) {
	defer derrors.Wrap(&err, "c.ExpireNode(%q)", nodeID)

	_, err = result(c.api.ExpireNodeWithResponse(ctx, nodeID, nil))
	return err
}

// SetNodeApproval pauses or resumes nodeID's device, and with it every other
// node registered from the same device. A paused device stays logged in, but
// reaches no peer.
func (c *Client) SetNodeApproval(ctx context.Context, nodeID string, approved bool) (err error) {
	defer derrors.Wrap(&err, "c.SetNodeApproval(%q, %t)", nodeID, approved)

	_, err = result(c.api.SetNodeApprovalWithResponse(ctx, nodeID, nil, clientv0.SetNodeApprovalJSONRequestBody{Approved: approved}))
	return err
}

// SetNodeExpiry sets nodeID's key expiry to at, re-enabling expiry for a node
// that never expired.
func (c *Client) SetNodeExpiry(ctx context.Context, nodeID string, at time.Time) (err error) {
	defer derrors.Wrap(&err, "c.SetNodeExpiry(%q, %s)", nodeID, at.Format(time.RFC3339))

	return c.updateNodeExpiry(ctx, nodeID, nullable.NewNullableWithValue(at.Format(time.RFC3339)))
}

// DisableNodeExpiry makes nodeID's key never expire, or returns ErrNotFound
// if there is no such node.
func (c *Client) DisableNodeExpiry(ctx context.Context, nodeID string) (err error) {
	defer derrors.Wrap(&err, "c.DisableNodeExpiry(%q)", nodeID)

	return c.updateNodeExpiry(ctx, nodeID, nullable.NewNullNullable[string]())
}

// updateNodeExpiry sets nodeID's expiry, null meaning never.
func (c *Client) updateNodeExpiry(ctx context.Context, nodeID string, expiry nullable.Nullable[string]) error {
	_, err := result(c.api.UpdateNodeWithResponse(ctx, nodeID, nil, clientv0.UpdateNodeJSONRequestBody{Expiry: expiry}))
	return err
}

// DeleteNode permanently removes nodeID from the tailnet.
func (c *Client) DeleteNode(ctx context.Context, nodeID string) (err error) {
	defer derrors.Wrap(&err, "c.DeleteNode(%q)", nodeID)

	return noResult(c.api.DeleteNodeWithResponse(ctx, nodeID, nil))
}

// ListPreAuthKeys returns every pre-authentication key for this
// organization's tailnet, across all users (and tag-only keys), including
// revoked keys headscale still keeps.
func (c *Client) ListPreAuthKeys(ctx context.Context) (_ []PreAuthKey, err error) {
	defer derrors.Wrap(&err, "c.ListPreAuthKeys()")

	keys, err := c.api.ListAuthKeysAll(ctx, nil)
	if err != nil {
		return nil, headscaleError(err)
	}
	return convert(keys, toPreAuthKey), nil
}

// CreatePreAuthKey creates a new pre-authentication key per params. The
// returned PreAuthKey.Key is the plaintext key value; headscale never
// exposes it again after this call. A key with ACLTags is owned by its tags,
// so UserID is ignored then.
func (c *Client) CreatePreAuthKey(ctx context.Context, params CreatePreAuthKeyParams) (_ PreAuthKey, err error) {
	defer derrors.Wrap(&err, "c.CreatePreAuthKey(%q)", params.UserID)

	body := clientv0.CreateAuthKeyJSONRequestBody{
		Reusable:  &params.Reusable,
		Ephemeral: &params.Ephemeral,
		Expiry:    &params.Expiration,
	}
	if len(params.ACLTags) > 0 {
		body.Tags = &params.ACLTags
	} else {
		body.UserId = &params.UserID
	}
	out, err := result(c.api.CreateAuthKeyWithResponse(ctx, body))
	if err != nil {
		return PreAuthKey{}, err
	}
	key := toPreAuthKey(clientv0.AuthKey{
		Id:        out.Id,
		Prefix:    out.Prefix,
		Owner:     out.Owner,
		Reusable:  out.Reusable,
		Ephemeral: out.Ephemeral,
		Used:      out.Used,
		Created:   out.Created,
		Expiry:    out.Expiry,
		State:     out.State,
	})
	key.Key = out.Key
	return key, nil
}

// RevokePreAuthKey makes the pre-authentication key identified by id stop
// working. headscale keeps listing it, revoked, for a while.
func (c *Client) RevokePreAuthKey(ctx context.Context, id string) (err error) {
	defer derrors.Wrap(&err, "c.RevokePreAuthKey(%q)", id)

	return noResult(c.api.DeleteAuthKeyWithResponse(ctx, id))
}

// GetPolicy returns the organization's access control policy.
func (c *Client) GetPolicy(ctx context.Context) (_ string, err error) {
	defer derrors.Wrap(&err, "c.GetPolicy()")

	out, err := result(c.api.GetPolicyWithResponse(ctx))
	if err != nil {
		return "", err
	}
	return out.Policy, nil
}

// PolicyError is headscale's reason for rejecting a policy, such as a syntax
// problem or the failing entries of its "tests" block (one per line).
type PolicyError struct {
	Reason string
}

func (e *PolicyError) Error() string { return e.Reason }

// SetPolicy replaces the organization's access control policy with
// content (HuJSON), taking effect immediately. headscale reloads its
// policy live in database mode, no restart required. It returns a
// *PolicyError if headscale rejects the policy, including when the policy's
// "tests" fail.
func (c *Client) SetPolicy(ctx context.Context, content string) (err error) {
	defer derrors.Wrap(&err, "c.SetPolicy()")

	return c.setPolicy(ctx, content, false)
}

// CheckPolicy validates content against the organization's live users and
// machines, running the policy's "tests", without saving it. It returns a
// *PolicyError if headscale rejects the policy.
func (c *Client) CheckPolicy(ctx context.Context, content string) (err error) {
	defer derrors.Wrap(&err, "c.CheckPolicy()")

	return c.setPolicy(ctx, content, true)
}

func (c *Client) setPolicy(ctx context.Context, content string, dryRun bool) error {
	resp, err := c.api.SetPolicyWithResponse(ctx, &clientv0.SetPolicyParams{DryRun: &dryRun},
		clientv0.SetPolicyJSONRequestBody{Policy: content})
	if err != nil {
		return err
	}
	if _, err := resp.Result(); err != nil {
		return policyError(err)
	}
	return nil
}

// policyError returns a *PolicyError when headscale rejected the policy
// itself, and otherwise the generic error from headscaleError.
func policyError(err error) error {
	var re *clientv0.ResponseError
	if !errors.As(err, &re) || re.Problem == nil || re.Problem.Code != clientv0.ProblemCodePolicyInvalid {
		return headscaleError(err)
	}
	var details clientv0.PolicyInvalidDetails
	if b, err := json.Marshal(re.Problem.Details); err == nil {
		_ = json.Unmarshal(b, &details)
	}
	var lines []string
	for _, e := range details.PolicyErrors {
		lines = append(lines, e.Message)
	}
	for _, t := range details.FailedTests {
		lines = append(lines, fmt.Sprintf("test %d: %s -> %s: want %s, got %s", t.Index+1, t.Src, t.Dst, t.Want, t.Got))
	}
	if len(lines) == 0 {
		lines = append(lines, re.Problem.Detail)
	}
	return &PolicyError{Reason: strings.Join(lines, "\n")}
}

// toNode converts a generated Node into the plain Node shape handlers
// serve as JSON.
func toNode(n clientv0.Node) Node {
	node := Node{
		ID:              n.Id,
		MachineKey:      n.MachineKey,
		NodeKey:         n.NodeKey,
		IPAddresses:     n.Addresses,
		Name:            n.Hostname,
		GivenName:       n.Name,
		Expired:         n.Expired,
		Approved:        n.Approved,
		CreatedAt:       timeString(n.Created),
		RegisterMethod:  string(n.RegisterMethod),
		Online:          n.ConnectedToControl,
		Ephemeral:       n.Ephemeral,
		Tags:            []string{},
		ApprovedRoutes:  n.EnabledRoutes,
		AvailableRoutes: n.AdvertisedRoutes,
		SubnetRoutes:    n.ServingRoutes,
	}
	if owner, err := n.Owner.Get(); err == nil {
		node.User = ownerUser(owner)
		if owner.Tags != nil {
			node.Tags = owner.Tags
		}
	}
	if lastSeen := timeString(n.LastSeen.GetOrEmpty()); lastSeen != "" {
		node.LastSeen = &lastSeen
	}
	if expiry := timeString(n.Expiry.GetOrEmpty()); expiry != "" {
		node.Expiry = &expiry
	}
	return node
}

// toUser converts a generated User into the plain User shape handlers
// serve as JSON.
func toUser(u clientv0.User) User {
	return User{
		ID:          u.Id,
		Name:        u.Name,
		DisplayName: u.DisplayName,
		Email:       u.Email,
		CreatedAt:   timeString(u.Created),
		ProviderID:  u.ProviderId,
	}
}

// ownerUser returns the user owning a node or key, or nil when tags own it.
func ownerUser(o clientv0.Owner) *User {
	u, err := o.User.Get()
	if err != nil {
		return nil
	}
	return &User{ID: u.Id, Name: u.Name, DisplayName: u.DisplayName, Email: u.Email}
}

// toPreAuthKey converts a generated AuthKey into the plain PreAuthKey
// shape handlers serve as JSON. headscale lists only the non-secret prefix
// of a key, shown masked.
func toPreAuthKey(k clientv0.AuthKey) PreAuthKey {
	key := PreAuthKey{
		ID:         k.Id,
		Key:        "hskey-auth-" + k.Prefix + "-***",
		Reusable:   k.Reusable,
		Ephemeral:  k.Ephemeral,
		Used:       k.Used,
		ACLTags:    []string{},
		CreatedAt:  timeString(k.Created.GetOrEmpty()),
		Expiration: timeString(k.Expiry.GetOrEmpty()),
		Expired:    k.State == clientv0.AuthKeyStateExpired,
		Revoked:    k.State == clientv0.AuthKeyStateRevoked,
	}
	if owner, err := k.Owner.Get(); err == nil {
		key.User = ownerUser(owner)
		if owner.Tags != nil {
			key.ACLTags = owner.Tags
		}
	}
	return key
}

// timeString formats t as RFC3339, or "" if it's the zero value.
func timeString(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

// DeviceInfo is what a node reported about its host. Fields are empty until
// the node has reported them.
type DeviceInfo struct {
	OS              string `json:"os"`
	ClientVersion   string `json:"clientVersion"`
	Hostname        string `json:"hostname"`
	UpdateAvailable bool   `json:"updateAvailable"`
}

// GetDeviceInfo returns the host info reported by node nodeID, or
// ErrNotFound if this organization's tailnet has no such node.
func (c *Client) GetDeviceInfo(ctx context.Context, nodeID string) (_ DeviceInfo, err error) {
	defer derrors.Wrap(&err, "c.GetDeviceInfo(%q)", nodeID)

	n, err := result(c.api.GetNodeWithResponse(ctx, nodeID))
	if err != nil {
		return DeviceInfo{}, err
	}
	return DeviceInfo{OS: n.Os, ClientVersion: n.ClientVersion, Hostname: n.Hostname, UpdateAvailable: n.UpdateAvailable}, nil
}
