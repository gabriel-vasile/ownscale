package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gabriel-vasile/ownscale/hscl"
)

func TestListAuthKeysReturnsKeysAndUsers(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, _ := activeOrgUser(t, h, queries)

	req := withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodGet, "/api/auth-keys", nil), user), client)
	rec := httptest.NewRecorder()
	h.ListAuthKeys(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		AuthKeys []hscl.PreAuthKey `json:"authKeys"`
		Users    []hscl.User       `json:"users"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(body.AuthKeys) != 1 || body.AuthKeys[0].ID != "1" {
		t.Errorf("unexpected auth keys: %+v", body.AuthKeys)
	}
	if len(body.Users) != 2 {
		t.Errorf("got %d users, want 2", len(body.Users))
	}
}

// TestCreateAuthKeyValidation covers the two request-body validation
// errors CreateAuthKey rejects with 400 before ever calling the fake
// headscale server.
func TestCreateAuthKeyValidation(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{name: "requires user or tags", body: `{"expiryDays":90}`},
		{name: "requires expiry days", body: `{"memberId":"1","expiryDays":0}`},
		{name: "rejects overflowing expiry", body: `{"memberId":"1","expiryDays":106752}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, queries := newTestHandlers(t)
			user, client, _ := activeOrgUser(t, h, queries)

			req := withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/auth-keys", strings.NewReader(tc.body)), user), client)
			rec := httptest.NewRecorder()
			h.CreateAuthKey(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want 400: %s", rec.Code, rec.Body.String())
			}
		})
	}
}

func TestCreateAuthKeySuccess(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, requests := activeOrgUser(t, h, queries)

	body := strings.NewReader(`{"userId":"1","reusable":true,"expiryDays":90,"aclTags":["tag:server"]}`)
	req := withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/auth-keys", body), user), client)
	rec := httptest.NewRecorder()
	h.CreateAuthKey(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		AuthKey hscl.PreAuthKey `json:"authKey"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if resp.AuthKey.Key != "hskey-auth-newkey-secret" {
		t.Errorf("unexpected auth key: %+v", resp.AuthKey)
	}
	last := (*requests)[len(*requests)-1]
	if last.Method != http.MethodPost || last.URL.Path != v0+"/auth-keys" {
		t.Errorf("unexpected upstream request: %s %s", last.Method, last.URL.Path)
	}
}

func TestCreateAuthKeyTagOnly(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, _ := activeOrgUser(t, h, queries)

	body := strings.NewReader(`{"aclTags":["tag:server"],"expiryDays":90}`)
	req := withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/auth-keys", body), user), client)
	rec := httptest.NewRecorder()
	h.CreateAuthKey(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
}

func TestRevokeAuthKey(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, requests := activeOrgUser(t, h, queries)

	req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodDelete, "/api/auth-keys/1", nil), user), client), "id", "1")
	rec := httptest.NewRecorder()
	h.RevokeAuthKey(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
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

	body := strings.NewReader(`{"aclTags":["tag:brand-new"],"expiryDays":1}`)
	req := withHeadscaleClientOrg(withTestUser(httptest.NewRequest(http.MethodPost, "/api/auth-keys", body), owner), o.client, o.org)
	rec := httptest.NewRecorder()
	h.CreateAuthKey(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	policy, err := o.client.GetPolicy(t.Context())
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	if !strings.Contains(policy, `"tag:brand-new"`) {
		t.Errorf("policy has no owner for tag:brand-new: %s", policy)
	}
}
