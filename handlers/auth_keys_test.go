package handlers

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestListAuthKeysReturnsKeysAndUsers(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, _ := activeOrgUser(t, h, queries)

	out, err := h.listAuthKeys(userHeadscaleContext(t, user, client), &struct{}{})
	if err != nil {
		t.Fatalf("listAuthKeys: %v", err)
	}
	if len(out.Body.AuthKeys) != 1 || out.Body.AuthKeys[0].ID != "1" {
		t.Errorf("unexpected auth keys: %+v", out.Body.AuthKeys)
	}
	if len(out.Body.Users) != 2 {
		t.Errorf("got %d users, want 2", len(out.Body.Users))
	}
}

// createKeyIn is the input of createAuthKey.
func createKeyIn(memberID string, tags []string, expiryDays int) *createAuthKeyInput {
	in := &createAuthKeyInput{}
	in.Body.MemberID = memberID
	in.Body.ACLTags = tags
	in.Body.ExpiryDays = expiryDays
	return in
}

func TestCreateAuthKey(t *testing.T) {
	tests := []struct {
		name       string
		in         func(ownerID string) *createAuthKeyInput
		wantStatus int
	}{
		{"requires user or tags", func(string) *createAuthKeyInput { return createKeyIn("", nil, 90) }, http.StatusBadRequest},
		{"tag only", func(string) *createAuthKeyInput { return createKeyIn("", []string{"tag:server"}, 90) }, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, queries := newTestHandlers(t)
			user, client, requests := activeOrgUser(t, h, queries)

			out, err := h.createAuthKey(userHeadscaleContext(t, user, client), tt.in(user.ID))
			if got := statusOf(t, err); got != tt.wantStatus {
				t.Fatalf("status = %d, want %d (%v)", got, tt.wantStatus, err)
			}
			if err != nil {
				return
			}
			if out.Body.AuthKey.Key != "hskey-auth-newkey-secret" {
				t.Errorf("unexpected auth key: %+v", out.Body.AuthKey)
			}
			last := (*requests)[len(*requests)-1]
			if last.Method != http.MethodPost || last.URL.Path != v0+"/auth-keys" {
				t.Errorf("unexpected upstream request: %s %s", last.Method, last.URL.Path)
			}
		})
	}
}

// TestCreateAuthKeyExpiryBounds checks that the API refuses an expiry of no
// days, or one so long it would overflow into the past.
func TestCreateAuthKeyExpiryBounds(t *testing.T) {
	for _, days := range []string{"0", "106752"} {
		t.Run(days, func(t *testing.T) {
			h, queries := newTestHandlers(t)
			user, client, _ := activeOrgUser(t, h, queries)
			body := `{"memberId":"` + user.ID + `","expiryDays":` + days + `,"reusable":false,"ephemeral":false}`
			req := withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/auth-keys", strings.NewReader(body)), user), client)
			rec := httptest.NewRecorder()
			serveAPI(h, rec, req)
			if rec.Code != http.StatusUnprocessableEntity {
				t.Errorf("status = %d, want 422: %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestRevokeAuthKey(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, requests := activeOrgUser(t, h, queries)

	if _, err := h.revokeAuthKey(userHeadscaleContext(t, user, client), &idInput{ID: "1"}); err != nil {
		t.Fatalf("revokeAuthKey: %v", err)
	}
	last := (*requests)[len(*requests)-1]
	if last.Method != http.MethodDelete || !strings.HasSuffix(last.URL.Path, "/auth-keys/1") {
		t.Errorf("unexpected upstream request: %s %s", last.Method, last.URL)
	}
}

// TestCreateTaggedAuthKeyWithNewTag: headscale refuses a key with a tag
// the policy has no owner for, so creating one adds the tag to tagOwners.
func TestCreateTaggedAuthKeyWithNewTag(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "google", "owner@corp.com", true)

	ctx := withOrgHeadscale(userContext(t, owner), o.client, o.org)
	if _, err := h.createAuthKey(ctx, createKeyIn("", []string{"tag:brand-new"}, 1)); err != nil {
		t.Fatalf("createAuthKey: %v", err)
	}
	policy, err := o.client.GetPolicy(t.Context())
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	if !strings.Contains(policy, `"tag:brand-new"`) {
		t.Errorf("policy has no owner for tag:brand-new: %s", policy)
	}
}
