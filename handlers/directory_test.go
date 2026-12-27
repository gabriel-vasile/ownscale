package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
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

// TestDirectorySuspendsMembers: a directory pauses and resumes the devices
// of the member it reports, and nobody else's.
func TestDirectorySuspendsMembers(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createEmployee(t, h, RoleOwner, "oidc", "id-owner")
	member := o.createEmployee(t, h, RoleMember, "oidc", "id-ana")
	// The same ID at another provider is somebody else.
	google := o.createEmployee(t, h, RoleMember, "google", "id-ana")
	node := o.registerMachine(t, member, "ana-laptop")
	token := connectDirectory(t, h, owner)

	id := mustCallSCIM(t, h, token, http.MethodPost, "/Users", `{"externalId":"id-ana","userName":"ana"}`, http.StatusCreated).ID
	setActive := func(active string) {
		t.Helper()
		mustCallSCIM(t, h, token, http.MethodPatch, "/Users/"+id, patchPrefix+`{"op":"Replace","path":"active","value":"`+active+`"}]}`, http.StatusOK)
	}
	check := func(when string, suspended bool) {
		t.Helper()
		if got := getUser(t, h, member.ID).Suspended != 0; got != suspended {
			t.Errorf("%s: suspended = %t, want %t", when, got, suspended)
		}
		if n := getNode(t, o.client, node.ID); n.Approved == suspended || n.Expired {
			t.Errorf("%s: device approved = %t, expired = %t", when, n.Approved, n.Expired)
		}
	}
	check("active", false)
	setActive("False")
	check("inactive", true)
	if getUser(t, h, google.ID).Suspended != 0 {
		t.Error("a member with another login provider was suspended")
	}
	if rec, _ := setSuspended(t, h, owner, member, false); rec.Code != http.StatusConflict {
		t.Errorf("admin restores an inactive person: status = %d, want %d", rec.Code, http.StatusConflict)
	}
	setActive("True")
	check("active again", false)

	mustSetSuspended(t, h, owner, member, true)
	setActive("False")
	setActive("True")
	check("suspended by an admin too", true)
	mustSetSuspended(t, h, owner, member, false)
	check("restored by the admin", false)

	mustCallSCIM(t, h, token, http.MethodDelete, "/Users/"+id, "", http.StatusNoContent)
	check("deleted from the directory", true)
	rec := httptest.NewRecorder()
	h.DeleteDirectory(rec, withTestUser(httptest.NewRequest(http.MethodDelete, "/api/directory", nil), owner))
	check("directory disconnected", true)
	mustSetSuspended(t, h, owner, member, false)
	check("restored without a directory", false)
}

func TestDirectoryAndJoining(t *testing.T) {
	tests := []struct {
		name        string
		report      string
		preapproved bool
		wantStatus  int
		wantPending int64
	}{
		{name: "active", report: `{"externalId":"new-user-id","userName":"new"}`, preapproved: true, wantStatus: http.StatusCreated},
		{name: "unknown", report: `{"externalId":"somebody-else","userName":"new@acme.com"}`, wantStatus: http.StatusCreated, wantPending: 1},
		{name: "inactive", report: `{"externalId":"new-user-id","userName":"new","active":false}`, wantStatus: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupSessions()
			h, _ := newTestHandlers(t)
			owner := createOwner(t, h)
			cookie := beginPendingSignUp(t, h, owner.OrganizationID)
			token := connectDirectory(t, h, owner)
			mustCallSCIM(t, h, token, http.MethodPost, "/Users", tt.report, http.StatusCreated)

			req := httptest.NewRequest(http.MethodGet, "/api/pending-signup", nil)
			req.AddCookie(cookie)
			rec := httptest.NewRecorder()
			h.GetPendingSignUp(rec, req)
			var preview struct{ Organizations []pendingSignUpOrganization }
			if err := json.Unmarshal(rec.Body.Bytes(), &preview); err != nil || len(preview.Organizations) != 1 ||
				preview.Organizations[0].Approved != tt.preapproved {
				t.Errorf("preview = %s, want approved = %t", rec.Body, tt.preapproved)
			}

			if rec := completePendingSignUp(t, h, cookie, signUpChoiceJoin, owner.OrganizationID); rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantStatus, rec.Body)
			}
			user, err := newSignUpUser(t, h)
			if tt.wantStatus != http.StatusCreated {
				if err == nil {
					t.Error("an account was created")
				}
				return
			}
			if err != nil || user.PendingApproval != tt.wantPending || user.Suspended != 0 {
				t.Errorf("user = %+v, %v, want pending = %d", user, err, tt.wantPending)
			}
			if tt.wantPending != 0 {
				mustCallSCIM(t, h, token, http.MethodPost, "/Users", `{"externalId":"new-user-id","userName":"new"}`, http.StatusCreated)
				if user := getUser(t, h, user.ID); user.PendingApproval != 0 {
					t.Error("still waiting for approval after the directory reported them")
				}
			}
		})
	}
}

// TestInvitationFollowsDirectory: an invitation doesn't let in someone the
// directory lists as inactive.
func TestInvitationFollowsDirectory(t *testing.T) {
	setupSessions()
	h, queries := newTestHandlers(t)
	owner := createOwner(t, h)
	beginPendingSignUp(t, h, owner.OrganizationID)
	token := connectDirectory(t, h, owner)
	mustCallSCIM(t, h, token, http.MethodPost, "/Users", `{"externalId":"new-user-id","userName":"new","active":false}`, http.StatusCreated)

	inviteInto(t, queries, owner.OrganizationID, owner.ID, "testtoken")
	req := httptest.NewRequest(http.MethodGet, "/auth/oidc/callback", nil)
	req.AddCookie(&http.Cookie{Name: nextCookieName, Value: "/invite/testtoken"})
	h.AuthCallback(httptest.NewRecorder(), req)
	user, err := newSignUpUser(t, h)
	if err != nil {
		t.Fatal(err)
	}
	if user.OrganizationID != owner.OrganizationID || user.Suspended == 0 {
		t.Errorf("user = %+v, want them suspended in the inviting organization", user)
	}
}

// TestDirectoryOwner: an owner who left is reported, and suspended only
// once somebody else owns the organization.
func TestDirectoryOwner(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createEmployee(t, h, RoleOwner, "oidc", "id-owner")
	admin := o.createEmployee(t, h, RoleAdmin, "oidc", "id-admin")
	token := connectDirectory(t, h, owner)
	mustCallSCIM(t, h, token, http.MethodPost, "/Users", `{"externalId":"id-owner","userName":"owner","active":false}`, http.StatusCreated)

	if res := getDirectory(t, h, admin); !res.OwnerLeft || len(res.Unmatched) != 1 || res.Unmatched[0].ID != admin.ID {
		t.Errorf("directory = %+v, want the owner reported and the admin unmatched", res)
	}
	if isSuspended(t, h.queries, owner.ID) {
		t.Fatal("the owner was suspended")
	}
	rec := httptest.NewRecorder()
	h.TransferOwnership(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"memberId":"`+admin.ID+`"}`)), owner))
	if rec.Code != http.StatusOK {
		t.Fatalf("TransferOwnership = %d %s", rec.Code, rec.Body)
	}
	if !isSuspended(t, h.queries, owner.ID) {
		t.Error("the previous owner wasn't suspended")
	}
	if res := getDirectory(t, h, admin); !res.Connected || res.OwnerLeft {
		t.Errorf("directory = %+v, want it kept, as the company is the same", res)
	}
}

func TestDirectoryNeedsAutoJoin(t *testing.T) {
	h, org, users := newOrgTestHandlers(t, RoleOwner, RoleMember)
	create := func(caller sqlcgen.User) int {
		rec := httptest.NewRecorder()
		h.CreateDirectoryToken(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/api/directory/token", nil), caller))
		return rec.Code
	}
	if got := create(users[1]); got != http.StatusForbidden {
		t.Errorf("member: status = %d, want %d", got, http.StatusForbidden)
	}
	if got := create(users[0]); got != http.StatusBadRequest {
		t.Errorf("without auto-join: status = %d, want %d", got, http.StatusBadRequest)
	}

	token := connectDirectory(t, h, users[0])
	other := dbtest.CreateUser(t, h.queries.Queries, org.ID, RoleMember)
	req := httptest.NewRequest(http.MethodDelete, "/api/join-rules/oidc/acme.com", nil)
	req.SetPathValue("provider", "oidc")
	req.SetPathValue("key", "acme.com")
	h.DeleteJoinRule(httptest.NewRecorder(), withTestUser(req, users[0]))
	if res := getDirectory(t, h, users[0]); res.Connected {
		t.Error("still connected after auto-join was turned off")
	}
	mustCallSCIM(t, h, token, http.MethodGet, "/Users", "", http.StatusUnauthorized)
	if isSuspended(t, h.queries, other.ID) {
		t.Error("disconnecting suspended a member")
	}
}
