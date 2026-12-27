package handlers

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	dbpkg "github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/hscl/hstest"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// setSuspended suspends or restores target as caller, and returns the
// response with its devicesUpdated.
func setSuspended(t *testing.T, h *Handlers, caller, target sqlcgen.User, suspended bool) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	handle := h.RestoreMember
	if suspended {
		handle = h.SuspendMember
	}
	req := withPathValue(httptest.NewRequest(http.MethodPost, "/api/members/"+target.ID, nil), "id", target.ID)
	rec := httptest.NewRecorder()
	handle(rec, withTestUser(req, caller))
	var body struct {
		DevicesUpdated bool `json:"devicesUpdated"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode %q: %v", rec.Body, err)
	}
	return rec, body.DevicesUpdated
}

func mustSetSuspended(t *testing.T, h *Handlers, caller, target sqlcgen.User, suspended bool) {
	t.Helper()
	if rec, updated := setSuspended(t, h, caller, target, suspended); rec.Code != http.StatusOK || !updated {
		t.Fatalf("suspended=%t: status = %d, body = %s", suspended, rec.Code, rec.Body)
	}
}

func isSuspended(t *testing.T, q *dbpkg.TxQueries, id string) bool {
	t.Helper()
	u, err := q.GetUserByID(t.Context(), id)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	return u.Suspended != 0
}

func getNode(t *testing.T, client *hscl.Client, id string) hscl.Node {
	t.Helper()
	n, err := client.GetNode(t.Context(), id)
	if err != nil {
		t.Fatalf("GetNode: %v", err)
	}
	return n
}

func TestSuspendMemberPermissions(t *testing.T) {
	tests := []struct {
		name       string
		callerRole string
		targetRole string
		self       bool
		otherOrg   bool
		wantStatus int
	}{
		{name: "owner suspends admin", callerRole: RoleOwner, targetRole: RoleAdmin, wantStatus: http.StatusOK},
		{name: "admin suspends member", callerRole: RoleAdmin, targetRole: RoleMember, wantStatus: http.StatusOK},
		{name: "member can't", callerRole: RoleMember, targetRole: RoleMember, wantStatus: http.StatusForbidden},
		{name: "owner can't be suspended", callerRole: RoleAdmin, targetRole: RoleOwner, wantStatus: http.StatusBadRequest},
		{name: "nobody suspends themselves", callerRole: RoleAdmin, self: true, wantStatus: http.StatusBadRequest},
		{name: "another organization's member", callerRole: RoleOwner, targetRole: RoleMember, otherOrg: true, wantStatus: http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, org, users := newOrgTestHandlers(t, tt.callerRole)
			target := users[0]
			if !tt.self {
				if tt.otherOrg {
					org = insertOrg(t, h.queries, "other")
				}
				target = dbtest.CreateUser(t, h.queries.Queries, org.ID, tt.targetRole)
			}

			rec, _ := setSuspended(t, h, users[0], target, true)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantStatus, rec.Body)
			}
			if got, want := isSuspended(t, h.queries, target.ID), tt.wantStatus == http.StatusOK; got != want {
				t.Errorf("suspended = %t, want %t", got, want)
			}
		})
	}
}

// TestSuspendPausesDevices: suspending pauses only that member's devices and
// revokes only their keys, and restoring needs no new login.
func TestSuspendPausesDevices(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "oidc", "member@corp.com", true)
	ownerNode := o.registerMachine(t, owner, "owner-laptop")
	memberNode := o.registerMachine(t, member, "member-laptop")
	for _, u := range []sqlcgen.User{owner, member} {
		if _, err := o.client.CreatePreAuthKey(t.Context(), hscl.CreatePreAuthKeyParams{UserID: u.HeadscaleUserID, Expiration: time.Now().Add(time.Hour)}); err != nil {
			t.Fatalf("CreatePreAuthKey: %v", err)
		}
	}

	mustSetSuspended(t, h, owner, member, true)
	if n := getNode(t, o.client, memberNode.ID); n.Approved || n.Expired {
		t.Errorf("suspended member's device: approved = %t, expired = %t, want paused but logged in", n.Approved, n.Expired)
	}
	if !getNode(t, o.client, ownerNode.ID).Approved {
		t.Error("owner's device was paused too")
	}
	keys, err := o.client.ListPreAuthKeys(t.Context())
	if err != nil {
		t.Fatalf("ListPreAuthKeys: %v", err)
	}
	usable := map[string]bool{}
	for _, k := range keys {
		if k.User != nil && !k.Revoked && !k.Expired {
			usable[k.User.ID] = true
		}
	}
	if usable[member.HeadscaleUserID] || !usable[owner.HeadscaleUserID] {
		t.Errorf("headscale users with usable keys = %v, want only the owner's %s", usable, owner.HeadscaleUserID)
	}

	mustSetSuspended(t, h, owner, member, false)
	if n := getNode(t, o.client, memberNode.ID); !n.Approved || n.Expired {
		t.Errorf("restored member's device: approved = %t, expired = %t, want working", n.Approved, n.Expired)
	}
}

// TestSuspendSharedDevice: a device somebody else is also logged in to keeps
// working for them, and only the suspended member is logged out of it.
func TestSuspendSharedDevice(t *testing.T) {
	dataDir := hstest.TempDir(t)
	h, o := newRealOrgTestHandlersIn(t, dataDir)
	owner := o.createMember(t, h, RoleOwner, "oidc", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "oidc", "member@corp.com", true)
	ownerNode := o.registerMachine(t, owner, "shared")
	memberNode := o.registerMachine(t, member, "shared")

	// Only a real client can log in twice from one device, so give both
	// nodes the same machine key while headscale sleeps.
	if err := h.orgs.ForOrg(o.org).Sleep(t.Context()); err != nil {
		t.Fatalf("Sleep: %v", err)
	}
	pool, err := dbpkg.Connect(filepath.Join(dataDir, orgs.DBFile(o.org.Subdomain)))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	_, err = pool.ExecContext(t.Context(), "UPDATE nodes SET machine_key = (SELECT machine_key FROM nodes ORDER BY id LIMIT 1)")
	if err := errors.Join(err, pool.Close()); err != nil {
		t.Fatalf("share machine key: %v", err)
	}
	client, err := h.orgs.Ensure(t.Context(), o.org.Subdomain)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	mustSetSuspended(t, h, owner, member, true)
	if n := getNode(t, client, ownerNode.ID); !n.Approved || n.Expired {
		t.Errorf("owner's login: approved = %t, expired = %t, want working", n.Approved, n.Expired)
	}
	if !getNode(t, client, memberNode.ID).Expired {
		t.Error("suspended member is still logged in to the shared device")
	}
}

// TestSuspendWhileAsleep: suspending and restoring don't wake the
// organization, and apply once it starts.
func TestSuspendWhileAsleep(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "oidc", "member@corp.com", true)
	node := o.registerMachine(t, member, "member-laptop")

	for _, suspended := range []bool{true, false} {
		if err := h.orgs.ForOrg(o.org).Sleep(t.Context()); err != nil {
			t.Fatalf("Sleep: %v", err)
		}
		mustSetSuspended(t, h, owner, member, suspended)
		h.syncAllSuspensions(t.Context())
		if _, awake := h.orgs.AwakeClient(o.org.Subdomain); awake {
			t.Errorf("suspended=%t woke the organization", suspended)
		}
		client, err := h.orgs.Ensure(t.Context(), o.org.Subdomain)
		if err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		if got := getNode(t, client, node.ID).Approved; got == suspended {
			t.Errorf("suspended=%t: approved = %t after waking", suspended, got)
		}
	}
}

// TestSuspensionSyncCatchesUp: the background sync applies what headscale
// missed, including restoring the last suspended member.
func TestSuspensionSyncCatchesUp(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "oidc", "member@corp.com", true)
	mustSetSuspended(t, h, owner, member, true)

	// A login already underway can add a device after the suspension.
	late := o.registerMachine(t, member, "late-laptop")
	h.syncAllSuspensions(t.Context())
	if getNode(t, o.client, late.ID).Approved {
		t.Error("device added after the suspension still works")
	}

	if _, err := h.queries.SetUserSuspended(t.Context(), sqlcgen.SetUserSuspendedParams{Suspended: 0, ID: member.ID}); err != nil {
		t.Fatalf("SetUserSuspended: %v", err)
	}
	h.syncAllSuspensions(t.Context())
	if !getNode(t, o.client, late.ID).Approved {
		t.Error("restored member's device is still paused")
	}
}

func TestSuspendedMemberIsRefused(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "oidc", "member@corp.com", true)
	node := o.registerMachine(t, member, "member-laptop")
	mustSetSuspended(t, h, owner, member, true)
	member.Suspended = 1

	tests := []struct {
		name       string
		caller     sqlcgen.User
		handle     http.HandlerFunc
		id         string
		body       string
		wantStatus int
	}{
		{"deleting their account", member, h.DeleteAccount, "", "", http.StatusForbidden},
		{"becoming owner", owner, h.TransferOwnership, "", `{"memberId":"` + member.ID + `"}`, http.StatusConflict},
		{"getting a pre-auth key", owner, h.CreateAuthKey, "", `{"memberId":"` + member.ID + `","expiryDays":1}`, http.StatusConflict},
		{"getting a device", owner, h.RegisterMachine, "", `{"memberId":"` + member.ID + `","key":"` + strings.Repeat("a", 24) + `"}`, http.StatusConflict},
		{"extending a device's login", owner, h.ExpireMachine, node.ID, `{"mode":"disable"}`, http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tt.body))
			req.SetPathValue("id", tt.id)
			req = withTestUser(withHeadscaleClientOrg(req, o.client, o.org), tt.caller)
			rec := httptest.NewRecorder()
			tt.handle(rec, req)
			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d: %s", rec.Code, tt.wantStatus, rec.Body)
			}
		})
	}
	if _, err := h.queries.GetUserByID(t.Context(), member.ID); err != nil {
		t.Errorf("suspended member: %v, want them kept", err)
	}
}
