package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
)

func getUser(t *testing.T, h *Handlers, id string) sqlcgen.User {
	t.Helper()
	u, err := h.queries.GetUserByID(t.Context(), id)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	return u
}

func getDirectory(t *testing.T, h *Handlers, caller sqlcgen.User) directoryResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	h.GetDirectory(rec, withTestUser(httptest.NewRequest(http.MethodGet, "/api/directory", nil), caller))
	var res directoryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("GetDirectory = %d %s", rec.Code, rec.Body)
	}
	return res
}

// TestDirectorySuspendsMembers: a directory logs out the member it reports,
// and nobody else, and lets them back in.
func TestDirectorySuspendsMembers(t *testing.T) {
	const deactivate = patchPrefix + `{"op":"replace","value":{"active":false}}]}`
	tests := []struct {
		name         string
		method, body string
		wantStatus   int
		// wantBack is whether the directory can reactivate them.
		wantBack bool
	}{
		{name: "patched", method: http.MethodPatch, body: deactivate, wantStatus: http.StatusOK, wantBack: true},
		{name: "replaced without externalId", method: http.MethodPut, body: userPrefix + `"userName":"ana","active":false}`, wantStatus: http.StatusOK, wantBack: true},
		{name: "deleted", method: http.MethodDelete, wantStatus: http.StatusNoContent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, o := newRealOrgTestHandlers(t)
			owner := o.createEmployee(t, h, RoleOwner, "oidc1", "id-owner")
			member := o.createEmployee(t, h, RoleMember, "oidc1", "id-ana")
			// The same ID at another provider is somebody else.
			google := o.createEmployee(t, h, RoleMember, "google", "id-ana")
			node, other := o.registerMachine(t, member, "ana-laptop"), o.registerMachine(t, google, "google-laptop")
			inviteInto(t, h.queries, o.org.ID, member.ID, "their-invite")
			token := connectDirectory(t, h, owner)
			id := createSCIMUser(t, h, token, "id-ana", "ana").ID
			if getNode(t, o.client, node.ID).Expired || isSuspended(t, h.queries, member.ID) {
				t.Fatal("suspended while active")
			}

			mustCallSCIM(t, h, token, tt.method, "/Users/"+id, tt.body, tt.wantStatus)
			if !isSuspended(t, h.queries, member.ID) || !getNode(t, o.client, node.ID).Expired {
				t.Error("the member wasn't suspended and logged out")
			}
			if isSuspended(t, h.queries, google.ID) || getNode(t, o.client, other.ID).Expired {
				t.Error("a member with another login provider was suspended or logged out")
			}
			if _, err := h.queries.GetInviteByToken(t.Context(), "their-invite"); !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("their invite: %v, want it deleted", err)
			}
			if !tt.wantBack {
				mustSetSuspended(t, h, owner, member, false)
				if isSuspended(t, h.queries, member.ID) {
					t.Error("still suspended after an admin restored them")
				}
				return
			}
			if rec := setSuspended(t, h, owner, member, false); rec.Code != http.StatusConflict {
				t.Errorf("admin restores them: status = %d, want %d", rec.Code, http.StatusConflict)
			}
			mustCallSCIM(t, h, token, http.MethodPatch, "/Users/"+id, patchPrefix+`{"op":"replace","value":{"active":true}}]}`, http.StatusOK)
			if isSuspended(t, h.queries, member.ID) {
				t.Error("still suspended after the directory reactivated them")
			}
			if !getNode(t, o.client, node.ID).Expired {
				t.Error("the device was logged in again")
			}
		})
	}
}

// TestDirectoryDeletesUnused: a directory deletes the accounts it created that
// nobody signed in to, unless an admin suspended them.
func TestDirectoryDeletesUnused(t *testing.T) {
	tests := []struct {
		name string
		// inactive is whether the directory deactivated them first.
		inactive bool
		// suspended is whether an admin suspended them first.
		suspended bool
	}{
		{name: "active"},
		{name: "inactive", inactive: true},
		{name: "suspended by an admin", suspended: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, o := newRealOrgTestHandlers(t)
			owner := o.createEmployee(t, h, RoleOwner, "oidc1", "id-owner")
			token := connectDirectory(t, h, owner)
			created := getUser(t, h, createSCIMUser(t, h, token, "id-ana", "ana").ID)
			if tt.inactive {
				mustCallSCIM(t, h, token, http.MethodPatch, "/Users/"+created.ID, patchPrefix+`{"op":"replace","value":{"active":false}}]}`, http.StatusOK)
			}
			if tt.suspended {
				mustSetSuspended(t, h, owner, created, true)
			}
			mustCallSCIM(t, h, token, http.MethodDelete, "/Users/"+created.ID, "", http.StatusNoContent)
			if tt.suspended {
				if !isSuspended(t, h.queries, created.ID) {
					t.Error("no longer suspended")
				}
				return
			}
			if _, err := h.queries.GetUserByID(t.Context(), created.ID); !errors.Is(err, sql.ErrNoRows) {
				t.Errorf("GetUserByID: %v, want the account deleted", err)
			}
			users, err := o.client.ListUsers(t.Context())
			if err != nil {
				t.Fatalf("ListUsers: %v", err)
			}
			for _, u := range users {
				if u.ID == created.HeadscaleUserID {
					t.Error("their headscale user is left")
				}
			}
			if again := createSCIMUser(t, h, token, "id-ana", "ana"); !again.Active {
				t.Errorf("created again: %+v, want them active", again)
			}
		})
	}
}

// TestDirectoryAndAdminSuspensions: neither the directory nor an admin
// undoes the other's suspension.
func TestDirectoryAndAdminSuspensions(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createEmployee(t, h, RoleOwner, "oidc1", "id-owner")
	member := o.createEmployee(t, h, RoleMember, "oidc1", "id-ana")
	token := connectDirectory(t, h, owner)
	id := createSCIMUser(t, h, token, "id-ana", "ana").ID
	setActive := func(active string) {
		t.Helper()
		mustCallSCIM(t, h, token, http.MethodPatch, "/Users/"+id, patchPrefix+`{"op":"replace","value":{"active":`+active+`}}]}`, http.StatusOK)
	}
	check := func(when string, want bool) {
		t.Helper()
		if got := isSuspended(t, h.queries, member.ID); got != want {
			t.Errorf("%s: suspended = %t, want %t", when, got, want)
		}
	}
	mustSetSuspended(t, h, owner, member, true)
	setActive("false")
	setActive("true")
	check("reactivated, but suspended by an admin", true)
	mustSetSuspended(t, h, owner, member, false)
	check("restored by the admin", false)

	setActive("false")
	rec := httptest.NewRecorder()
	h.DeleteDirectory(rec, withTestUser(httptest.NewRequest(http.MethodDelete, "/api/directory", nil), owner))
	check("directory disconnected", true)
	mustSetSuspended(t, h, owner, member, false)
	check("restored without a directory", false)
}

// TestDirectoryRetriesLogOut: a directory repeating itself logs out what an
// earlier attempt left behind.
func TestDirectoryRetriesLogOut(t *testing.T) {
	tests := []struct{ name, method, body string }{
		{name: "deactivated again", method: http.MethodPut, body: userPrefix + `"userName":"ana","active":false}`},
		{name: "deleted", method: http.MethodDelete},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, o := newRealOrgTestHandlers(t)
			owner := o.createEmployee(t, h, RoleOwner, "oidc1", "id-owner")
			member := o.createEmployee(t, h, RoleMember, "oidc1", "id-ana")
			token := connectDirectory(t, h, owner)
			id := mustCallSCIM(t, h, token, http.MethodPost, "/Users", userPrefix+`"externalId":"id-ana","userName":"ana","active":false}`, http.StatusCreated).ID
			left := o.registerMachine(t, member, "left-laptop")

			if res := callSCIM(t, h, token, tt.method, "/Users/"+id, tt.body); res.status >= 300 {
				t.Fatalf("status = %d", res.status)
			}
			if !getNode(t, o.client, left.ID).Expired {
				t.Error("device is logged in")
			}
		})
	}
}

// TestDirectoryLogOutFails: the directory is told about a failed logout, the
// suspension holds, and the directory still finds the person to try again.
func TestDirectoryLogOutFails(t *testing.T) {
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		t.Run(method, func(t *testing.T) {
			// This organization has no headscale database, so it can't start.
			h, org, users := newOrgTestHandlers(t, RoleOwner, RoleMember)
			token := connectDirectory(t, h, users[0])
			member := users[1]
			id := createSCIMUser(t, h, token, member.ProviderUserID, "ana").ID

			for range 2 {
				mustCallSCIM(t, h, token, method, "/Users/"+id, userPrefix+`"userName":"ana","active":false}`, http.StatusInternalServerError)
			}
			if u := getUser(t, h, member.ID); u.OrganizationID != org.ID || u.Suspended == 0 {
				t.Error("member isn't suspended")
			}
		})
	}
}

// TestDirectorySuspendsAtOnce: people reported at the same time are all
// logged out, though each logout restarts headscale.
func TestDirectorySuspendsAtOnce(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createEmployee(t, h, RoleOwner, "oidc1", "id-owner")
	token := connectDirectory(t, h, owner)
	var ids []string
	var nodes []hscl.Node
	for _, name := range []string{"ana", "bob", "eve", "dan"} {
		nodes = append(nodes, o.registerMachine(t, o.createEmployee(t, h, RoleMember, "oidc1", name), name))
		ids = append(ids, createSCIMUser(t, h, token, name, name).ID)
	}
	var wg sync.WaitGroup
	for _, id := range ids {
		wg.Go(func() {
			if res := callSCIM(t, h, token, http.MethodPatch, "/Users/"+id, patchPrefix+`{"op":"replace","value":{"active":false}}]}`); res.status != http.StatusOK {
				t.Errorf("status = %d, want %d", res.status, http.StatusOK)
			}
		})
	}
	wg.Wait()
	for _, n := range nodes {
		if !getNode(t, o.client, n.ID).Expired {
			t.Errorf("%s is logged in", n.Name)
		}
	}
}

// signInAsNew signs in the person beginPendingSignUp makes the login
// provider vouch for: new@acme.com, known as new-user-id.
func signInAsNew(t *testing.T, h *Handlers, cookies ...*http.Cookie) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/auth/oidc1/callback", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	rec := httptest.NewRecorder()
	h.AuthCallback(rec, req)
	return rec
}

// TestDirectoryFirstSignIn: people sign in to the account the directory
// created, and one that left finds it suspended, even with an invitation.
func TestDirectoryFirstSignIn(t *testing.T) {
	tests := []struct {
		name          string
		active        string
		choice        string
		invited       bool
		wantSuspended int64
	}{
		{name: "active", active: "true"},
		{name: "inactive", active: "false", wantSuspended: 1},
		{name: "inactive with an invitation", active: "false", invited: true, wantSuspended: 1},
		{name: "reported while choosing", active: "true", choice: signUpChoiceJoin},
		{name: "reported as inactive while choosing", active: "false", choice: signUpChoiceJoin, wantSuspended: 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupSessions()
			h, queries := newTestHandlers(t)
			owner := createOwner(t, h)
			pending := beginPendingSignUp(t, h, owner.OrganizationID)
			token := connectDirectory(t, h, owner)
			created := mustCallSCIM(t, h, token, http.MethodPost, "/Users", userPrefix+`"externalId":"new-user-id","userName":"new","active":`+tt.active+`}`, http.StatusCreated)
			if u := getUser(t, h, created.ID); u.LastLoginAt.Valid {
				t.Error("not marked as awaiting its first sign-in")
			}

			if tt.choice != "" {
				if rec := completePendingSignUp(t, h, pending, tt.choice); rec.Code != http.StatusCreated {
					t.Fatalf("CompletePendingSignUp = %d %s", rec.Code, rec.Body)
				}
			} else {
				var cookies []*http.Cookie
				if tt.invited {
					inviteInto(t, queries, owner.OrganizationID, owner.ID, "testtoken")
					cookies = append(cookies, &http.Cookie{Name: nextCookieName, Value: "/invite/testtoken"})
				}
				if rec := signInAsNew(t, h, cookies...); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") == joinPath {
					t.Fatalf("AuthCallback = %d to %q", rec.Code, rec.Header().Get("Location"))
				}
			}
			user, err := newSignUpUser(t, h)
			if err != nil {
				t.Fatalf("GetUserByProvider: %v", err)
			}
			if user.ID != created.ID || user.OrganizationID != owner.OrganizationID || !user.LastLoginAt.Valid || user.PendingApproval != 0 || user.Suspended != tt.wantSuspended {
				t.Errorf("user = %+v", user)
			}
		})
	}
}

// TestDirectoryCantClaimStrangers: an organization that reports somebody
// from another company neither gets them nor keeps them from signing up,
// also after disconnecting its directory.
func TestDirectoryCantClaimStrangers(t *testing.T) {
	tests := []struct {
		name       string
		disconnect bool
		choosing   bool
	}{
		{name: "connected"},
		{name: "disconnected", disconnect: true},
		{name: "claimed while they choose", choosing: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupSessions()
			h, queries := newTestHandlers(t)
			owner := createOwner(t, h)
			pending := beginPendingSignUp(t, h, owner.OrganizationID)

			attacker := createOwner(t, h)
			if _, err := queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
				Provider: "oidc1", MatchValue: "evil.com", OrganizationID: attacker.OrganizationID, Role: RoleMember,
			}); err != nil {
				t.Fatalf("CreateJoinRule: %v", err)
			}
			if err := queries.SetDirectoryToken(t.Context(), sqlcgen.SetDirectoryTokenParams{
				OrganizationID: attacker.OrganizationID, Provider: "oidc1", TokenHash: hashDirectoryToken("evil"),
			}); err != nil {
				t.Fatalf("SetDirectoryToken: %v", err)
			}
			claimed := createSCIMUser(t, h, "evil", "new-user-id", "new@acme.com")
			if tt.disconnect {
				if err := h.disconnectDirectory(t.Context(), attacker.OrganizationID); err != nil {
					t.Fatalf("disconnectDirectory: %v", err)
				}
			}

			if !tt.choosing {
				if rec := signInAsNew(t, h); rec.Header().Get("Location") != joinPath {
					t.Fatalf("AuthCallback = %d to %q, want the choice at %q", rec.Code, rec.Header().Get("Location"), joinPath)
				}
				if _, err := queries.GetUserByID(t.Context(), claimed.ID); !errors.Is(err, sql.ErrNoRows) {
					t.Errorf("the claimed account: %v, want it deleted", err)
				}
				return
			}
			if rec := completePendingSignUp(t, h, pending, signUpChoiceJoin); rec.Code != http.StatusCreated {
				t.Fatalf("CompletePendingSignUp = %d %s", rec.Code, rec.Body)
			}
			if u, err := newSignUpUser(t, h); err != nil || u.OrganizationID != owner.OrganizationID {
				t.Errorf("user = %+v, %v, want them in the organization they chose", u, err)
			}
		})
	}
}

// TestSignUpRecordsLogin: an account made by signing up is never taken for
// one nobody signed in to, which could be deleted.
func TestSignUpRecordsLogin(t *testing.T) {
	setupSessions()
	h, _ := newTestHandlers(t)
	owner := createOwner(t, h)
	if !owner.LastLoginAt.Valid {
		t.Error("a new account has no login")
	}
	cookie := beginPendingSignUp(t, h, owner.OrganizationID)
	if rec := completePendingSignUp(t, h, cookie, signUpChoiceNewOrg); rec.Code != http.StatusCreated {
		t.Fatalf("CompletePendingSignUp = %d %s", rec.Code, rec.Body)
	}
	before, err := newSignUpUser(t, h)
	if err != nil {
		t.Fatalf("GetUserByProvider: %v", err)
	}
	// Their company's auto-join rule is another organization's.
	if rec := signInAsNew(t, h); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") == joinPath {
		t.Fatalf("AuthCallback = %d to %q", rec.Code, rec.Header().Get("Location"))
	}
	if after, err := newSignUpUser(t, h); err != nil || after.ID != before.ID {
		t.Errorf("account = %+v, %v, want %s kept", after, err, before.ID)
	}
}

// TestOwnerMustHaveSignedIn: an account nobody proved to be theirs can't own
// the organization.
func TestOwnerMustHaveSignedIn(t *testing.T) {
	h, _, owner, token := newSCIMTestHandlers(t)
	ana := createSCIMUser(t, h, token, "id-ana", "ana")
	rec := httptest.NewRecorder()
	h.TransferOwnership(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"memberId":"`+ana.ID+`"}`)), owner))
	if rec.Code != http.StatusConflict || getUser(t, h, owner.ID).Role != RoleOwner {
		t.Errorf("TransferOwnership = %d %s, want %d", rec.Code, rec.Body, http.StatusConflict)
	}
}

// TestDirectoryOwner: the directory gets an error for an owner who left, and
// can suspend them once somebody else owns the organization.
func TestDirectoryOwner(t *testing.T) {
	const inactive = userPrefix + `"externalId":"id-owner","userName":"owner","active":false}`
	h, o, owner, token := newSCIMTestHandlers(t)
	admin := o.createEmployee(t, h, RoleAdmin, "oidc1", "id-admin")
	node := o.registerMachine(t, owner, "owner-laptop")
	checkUntouched := func(when string) {
		t.Helper()
		if u := getUser(t, h, owner.ID); u.Suspended != 0 || u.DirectoryInactive != 0 || getNode(t, o.client, node.ID).Expired {
			t.Errorf("%s: owner = %+v, want them active and logged in", when, u)
		}
	}

	mustCallSCIM(t, h, token, http.MethodPost, "/Users", inactive, http.StatusBadRequest)
	checkUntouched("reported as inactive")
	id := createSCIMUser(t, h, token, "id-owner", "owner").ID
	mustCallSCIM(t, h, token, http.MethodPut, "/Users/"+id, inactive, http.StatusBadRequest)
	mustCallSCIM(t, h, token, http.MethodPatch, "/Users/"+id, patchPrefix+`{"op":"replace","value":{"active":false}}]}`, http.StatusBadRequest)
	mustCallSCIM(t, h, token, http.MethodDelete, "/Users/"+id, "", http.StatusBadRequest)
	checkUntouched("deactivated and deleted")
	if !mustCallSCIM(t, h, token, http.MethodGet, "/Users/"+id, "", http.StatusOK).Active {
		t.Error("the directory is told the owner is inactive")
	}

	rec := httptest.NewRecorder()
	h.TransferOwnership(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"memberId":"`+admin.ID+`"}`)), owner))
	if rec.Code != http.StatusOK {
		t.Fatalf("TransferOwnership = %d %s", rec.Code, rec.Body)
	}
	mustCallSCIM(t, h, token, http.MethodDelete, "/Users/"+id, "", http.StatusNoContent)
	if !isSuspended(t, h.queries, owner.ID) || !getNode(t, o.client, node.ID).Expired {
		t.Error("the previous owner wasn't suspended and logged out")
	}
}

func TestCreateDirectoryToken(t *testing.T) {
	const oidc1, oidc2 = "oidc1", "oidc2"
	tests := []struct {
		name string
		role string
		// rules are the providers with auto-join on.
		rules      []string
		connected  string
		provider   string
		wantStatus int
		// wantFlag is what the SCIM URL ends with after its path.
		wantFlag string
	}{
		{name: "member", role: RoleMember, rules: []string{oidc1}, provider: oidc1, wantStatus: http.StatusForbidden},
		{name: "without auto-join", role: RoleOwner, provider: oidc1, wantStatus: http.StatusBadRequest},
		{name: "auto-join for another provider", role: RoleOwner, rules: []string{oidc2}, provider: oidc1, wantStatus: http.StatusBadRequest},
		{name: "provider without a directory", role: RoleOwner, rules: []string{"github"}, provider: "github", wantStatus: http.StatusBadRequest},
		{name: "google", role: RoleOwner, rules: []string{"google"}, provider: "google", wantStatus: http.StatusCreated},
		{name: "microsoft", role: RoleOwner, rules: []string{"microsoft"}, provider: "microsoft", wantStatus: http.StatusCreated, wantFlag: "?aadOptscim062020"},
		{name: "the chosen one of two", role: RoleOwner, rules: []string{oidc1, oidc2}, provider: oidc2, wantStatus: http.StatusCreated},
		{name: "new token", role: RoleOwner, rules: []string{oidc1, oidc2}, connected: oidc2, provider: oidc2, wantStatus: http.StatusCreated},
		{name: "another one is connected", role: RoleOwner, rules: []string{oidc1, oidc2}, connected: oidc1, provider: oidc2, wantStatus: http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, org, users := newOrgTestHandlers(t, tt.role)
			for _, p := range tt.rules {
				if _, err := h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
					Provider: p, MatchValue: "acme.com", OrganizationID: org.ID, Role: RoleMember,
				}); err != nil {
					t.Fatalf("CreateJoinRule: %v", err)
				}
			}
			if tt.connected != "" {
				if err := h.queries.SetDirectoryToken(t.Context(), sqlcgen.SetDirectoryTokenParams{
					OrganizationID: org.ID, Provider: tt.connected, TokenHash: "x",
				}); err != nil {
					t.Fatalf("SetDirectoryToken: %v", err)
				}
			}
			rec := httptest.NewRecorder()
			body := strings.NewReader(`{"provider":"` + tt.provider + `"}`)
			h.CreateDirectoryToken(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/api/directory/token", body), users[0]))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantStatus, rec.Body)
			}
			if rec.Code != http.StatusCreated {
				return
			}
			res := getDirectory(t, h, users[0])
			if res.Connected == nil || res.Connected.Name != tt.provider || len(res.Providers) != len(tt.rules) {
				t.Errorf("directory = %+v, want %s connected", res, tt.provider)
			}
			var created struct {
				URL string `json:"url"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
				t.Fatal(err)
			}
			if want := h.scimURL() + tt.wantFlag; created.URL != want || res.URL != want {
				t.Errorf("SCIM URL = %q when created and %q later, want %q", created.URL, res.URL, want)
			}
		})
	}
}

// TestDirectoryNeedsAutoJoin: turning auto-join off disconnects the directory.
func TestDirectoryNeedsAutoJoin(t *testing.T) {
	h, org, users := newOrgTestHandlers(t, RoleOwner)
	token := connectDirectory(t, h, users[0])
	other := dbtest.CreateUser(t, h.queries.Queries, org.ID, RoleMember)
	req := httptest.NewRequest(http.MethodDelete, "/api/join-rules/oidc1/acme.com", nil)
	req.SetPathValue("provider", "oidc1")
	req.SetPathValue("domain", "acme.com")
	h.DeleteJoinRule(httptest.NewRecorder(), withTestUser(req, users[0]))
	if res := getDirectory(t, h, users[0]); res.Connected != nil {
		t.Error("still connected after auto-join was turned off")
	}
	mustCallSCIM(t, h, token, http.MethodGet, "/Users", "", http.StatusUnauthorized)
	if isSuspended(t, h.queries, other.ID) {
		t.Error("disconnecting suspended a member")
	}
}
