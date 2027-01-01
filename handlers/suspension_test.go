package handlers

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	dbpkg "github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/hscl/hstest"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// setSuspended suspends or restores target as caller.
func setSuspended(t *testing.T, h *Handlers, caller, target sqlcgen.User, suspended bool) *httptest.ResponseRecorder {
	t.Helper()
	handle := h.RestoreMember
	if suspended {
		handle = h.SuspendMember
	}
	req := withPathValue(httptest.NewRequest(http.MethodPost, "/api/members/"+target.ID, nil), "id", target.ID)
	rec := httptest.NewRecorder()
	handle(rec, withTestUser(req, caller))
	return rec
}

func mustSetSuspended(t *testing.T, h *Handlers, caller, target sqlcgen.User, suspended bool) {
	t.Helper()
	if rec := setSuspended(t, h, caller, target, suspended); rec.Code != http.StatusOK {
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
			h, o := newRealOrgTestHandlers(t)
			caller := o.createMember(t, h, tt.callerRole, "oidc1", "caller@corp.com", true)
			target := caller
			switch {
			case tt.otherOrg:
				target = dbtest.CreateUser(t, h.queries.Queries, insertOrg(t, h.queries, "other").ID, tt.targetRole)
			case !tt.self:
				target = o.createMember(t, h, tt.targetRole, "oidc1", "target@corp.com", true)
			}

			rec := setSuspended(t, h, caller, target, true)
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantStatus, rec.Body)
			}
			if got, want := isSuspended(t, h.queries, target.ID), tt.wantStatus == http.StatusOK; got != want {
				t.Errorf("suspended = %t, want %t", got, want)
			}
		})
	}
}

// TestSuspendLogsOutDevices: suspending logs out only that member's devices
// and revokes only their keys, and restoring gives neither back.
func TestSuspendLogsOutDevices(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc1", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "oidc1", "member@corp.com", true)
	ownerNode := o.registerMachine(t, owner, "owner-laptop")
	memberNode := o.registerMachine(t, member, "member-laptop")
	for _, u := range []sqlcgen.User{owner, member} {
		if _, err := o.client.CreatePreAuthKey(t.Context(), hscl.CreatePreAuthKeyParams{UserID: u.HeadscaleUserID, Expiration: time.Now().Add(time.Hour)}); err != nil {
			t.Fatalf("CreatePreAuthKey: %v", err)
		}
	}

	for _, suspended := range []bool{true, false} {
		mustSetSuspended(t, h, owner, member, suspended)
		if !getNode(t, o.client, memberNode.ID).Expired {
			t.Errorf("suspended=%t: member's device is logged in", suspended)
		}
		if getNode(t, o.client, ownerNode.ID).Expired {
			t.Errorf("suspended=%t: owner's device was logged out", suspended)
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
			t.Errorf("suspended=%t: headscale users with usable keys = %v, want only the owner's %s", suspended, usable, owner.HeadscaleUserID)
		}
	}
}

// TestSuspendSharedDevice: a device somebody else is also logged in to keeps
// working for them.
func TestSuspendSharedDevice(t *testing.T) {
	dataDir := hstest.TempDir(t)
	h, o := newRealOrgTestHandlersIn(t, dataDir)
	owner := o.createMember(t, h, RoleOwner, "oidc1", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "oidc1", "member@corp.com", true)
	ownerNode := o.registerMachine(t, owner, "shared")
	memberNode := o.registerMachine(t, member, "shared")

	// Only a real client can log in twice from one device, so give both
	// nodes the same machine key while headscale sleeps.
	if err := h.orgs.ForOrg(o.org).Sleep(t.Context()); err != nil {
		t.Fatalf("Sleep: %v", err)
	}
	pool, err := dbpkg.Connect(filepath.Join(dataDir, orgs.DBFile(o.org.DataDir)))
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	_, err = pool.ExecContext(t.Context(), "UPDATE nodes SET machine_key = (SELECT machine_key FROM nodes ORDER BY id LIMIT 1)")
	if err := errors.Join(err, pool.Close()); err != nil {
		t.Fatalf("share machine key: %v", err)
	}
	client, err := h.orgs.Ensure(t.Context(), o.org.ID)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}

	mustSetSuspended(t, h, owner, member, true)
	if n := getNode(t, client, ownerNode.ID); n.Expired {
		t.Error("owner was logged out of the shared device")
	}
	if !getNode(t, client, memberNode.ID).Expired {
		t.Error("suspended member is still logged in to the shared device")
	}
}

// TestSuspendWhileAsleep: suspending a sleeping organization's member wakes
// it to log them out.
func TestSuspendWhileAsleep(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc1", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "oidc1", "member@corp.com", true)
	node := o.registerMachine(t, member, "member-laptop")

	if err := h.orgs.ForOrg(o.org).Sleep(t.Context()); err != nil {
		t.Fatalf("Sleep: %v", err)
	}
	mustSetSuspended(t, h, owner, member, true)
	client, err := h.orgs.Client(o.org.ID)
	if err != nil {
		t.Fatalf("Client: %v", err)
	}
	if !getNode(t, client, node.ID).Expired {
		t.Error("device is logged in")
	}
}

// TestSuspendAgain: suspending a suspended member logs out what an earlier
// attempt left behind.
func TestSuspendAgain(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc1", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "oidc1", "member@corp.com", true)
	mustSetSuspended(t, h, owner, member, true)
	left := o.registerMachine(t, member, "left-laptop")

	mustSetSuspended(t, h, owner, member, true)
	if !getNode(t, o.client, left.ID).Expired {
		t.Error("device is logged in")
	}
}

// TestLogOutConcurrently: members logged out at the same time all lose their
// logins, although each log-out restarts headscale.
func TestLogOutConcurrently(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	var members []sqlcgen.User
	var nodes []hscl.Node
	for i := range 4 {
		name := fmt.Sprintf("member%d", i)
		m := o.createMember(t, h, RoleMember, "oidc1", name+"@corp.com", true)
		members = append(members, m)
		nodes = append(nodes, o.registerMachine(t, m, name+"-laptop"))
	}

	var wg sync.WaitGroup
	for _, m := range members {
		wg.Go(func() {
			if err := h.logOut(t.Context(), o.org, m.HeadscaleUserID); err != nil {
				t.Errorf("logOut(%s): %v", m.Email, err)
			}
		})
	}
	wg.Wait()

	client, err := h.orgs.Ensure(t.Context(), o.org.ID)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	for i, n := range nodes {
		if !getNode(t, client, n.ID).Expired {
			t.Errorf("%s is logged in", members[i].Email)
		}
	}
}

// TestLogOutAfterRename: a request that loaded its organization before a rename
// ends the member's logins there, and none in the organization that took the
// old subdomain.
func TestLogOutAfterRename(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	member := o.createMember(t, h, RoleMember, "oidc1", "member@corp.com", true)
	if err := h.orgs.ForOrg(o.org).Rename(t.Context(), "bravo"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	newOrg, err := h.orgs.Create(t.Context(), "acme")
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	client, err := h.orgs.Ensure(t.Context(), newOrg.ID)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	// Each headscale numbers its users from 1, so IDs repeat between them.
	other, err := client.CreateUser(t.Context(), hscl.CreateUserParams{Name: "other"})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if other.ID != member.HeadscaleUserID {
		t.Fatalf("headscale user IDs = %s and %s, want the same", other.ID, member.HeadscaleUserID)
	}

	addKey := func(orgID, userID string) {
		t.Helper()
		client, err := h.orgs.Ensure(t.Context(), orgID)
		if err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		if _, err := client.CreatePreAuthKey(t.Context(), hscl.CreatePreAuthKeyParams{UserID: userID, Expiration: time.Now().Add(time.Hour)}); err != nil {
			t.Fatalf("CreatePreAuthKey: %v", err)
		}
	}
	usable := func(orgID string) bool {
		t.Helper()
		client, err := h.orgs.Ensure(t.Context(), orgID)
		if err != nil {
			t.Fatalf("Ensure: %v", err)
		}
		keys, err := client.ListPreAuthKeys(t.Context())
		if err != nil {
			t.Fatalf("ListPreAuthKeys: %v", err)
		}
		return slices.ContainsFunc(keys, func(k hscl.PreAuthKey) bool { return usableKeyOf(k, member.HeadscaleUserID) })
	}
	addKey(o.org.ID, member.HeadscaleUserID)
	addKey(newOrg.ID, other.ID)

	if err := h.logOut(t.Context(), o.org, member.HeadscaleUserID); err != nil {
		t.Fatalf("logOut: %v", err)
	}
	if usable(o.org.ID) {
		t.Error("the member's key is usable")
	}
	if !usable(newOrg.ID) {
		t.Error("the other organization's key was revoked")
	}
	if found, err := h.hasLogins(t.Context(), o.org, member.HeadscaleUserID); err != nil || found {
		t.Errorf("hasLogins = %t, %v, want false: those are the other organization's", found, err)
	}
}

// TestSuspendWithoutHeadscale: the suspension holds even if the devices
// can't be logged out, which the admin is told.
func TestSuspendWithoutHeadscale(t *testing.T) {
	// These organizations have no headscale database, so none starts.
	h, _, users := newOrgTestHandlers(t, RoleOwner, RoleMember)

	rec := setSuspended(t, h, users[0], users[1], true)
	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("status = %d, want %d: %s", rec.Code, http.StatusServiceUnavailable, rec.Body)
	}
	if !isSuspended(t, h.queries, users[1].ID) {
		t.Error("member isn't suspended")
	}
}

// TestSuspendDeletesInvites: suspending deletes only the member's unused
// invites.
func TestSuspendDeletesInvites(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc1", "owner@corp.com", true)
	admin := o.createMember(t, h, RoleAdmin, "oidc1", "admin@corp.com", true)

	tests := []struct {
		name      string
		createdBy string
		accepted  bool
		wantKept  bool
	}{
		{name: "their unused invite", createdBy: admin.ID},
		{name: "their used invite", createdBy: admin.ID, accepted: true, wantKept: true},
		{name: "someone else's invite", createdBy: owner.ID, wantKept: true},
	}
	ids := make([]string, len(tests))
	for i, tt := range tests {
		inv, err := h.queries.CreateInvite(t.Context(), sqlcgen.CreateInviteParams{
			ID: tt.name, OrganizationID: o.org.ID, Role: RoleMember, Token: tt.name,
			CreatedBy: tt.createdBy, ExpiresAt: time.Now().Add(time.Hour),
		})
		if err != nil {
			t.Fatalf("CreateInvite: %v", err)
		}
		ids[i] = inv.ID
		if tt.accepted {
			if _, err := h.queries.MarkInviteAcceptedIfPending(t.Context(), sqlcgen.MarkInviteAcceptedIfPendingParams{ID: inv.ID}); err != nil {
				t.Fatalf("MarkInviteAcceptedIfPending: %v", err)
			}
		}
	}

	mustSetSuspended(t, h, owner, admin, true)
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := h.queries.GetInvite(t.Context(), ids[i])
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("GetInvite: %v", err)
			}
			if kept := err == nil; kept != tt.wantKept {
				t.Errorf("kept = %t, want %t", kept, tt.wantKept)
			}
		})
	}
}

func TestSuspendedMemberIsRefused(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc1", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "oidc1", "member@corp.com", true)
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
