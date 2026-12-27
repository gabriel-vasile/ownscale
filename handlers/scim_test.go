package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

// connectDirectory turns on SSO auto-join for acme.com in orgID, connects a
// directory as manager and returns its token.
func connectDirectory(t *testing.T, h *Handlers, manager sqlcgen.User) string {
	t.Helper()
	params := sqlcgen.GetJoinRuleParams{Provider: "oidc", MatchValue: "acme.com"}
	if _, err := h.queries.GetJoinRule(t.Context(), params); err != nil {
		if _, err := h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
			Provider: "oidc", MatchValue: "acme.com", CompanyName: "acme.com", OrganizationID: manager.OrganizationID, Role: RoleMember,
		}); err != nil {
			t.Fatalf("CreateJoinRule: %v", err)
		}
	}
	rec := httptest.NewRecorder()
	h.CreateDirectoryToken(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/api/directory/token", nil), manager))
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusCreated || body.Token == "" {
		t.Fatalf("CreateDirectoryToken = %d %s", rec.Code, rec.Body)
	}
	return body.Token
}

type scimResult struct {
	status int
	scimUser
	ScimType     string     `json:"scimType"`
	TotalResults *int       `json:"totalResults"`
	Resources    []scimUser `json:"Resources"`
}

func callSCIM(t *testing.T, h *Handlers, token, method, path, body string) scimResult {
	t.Helper()
	req := httptest.NewRequest(method, SCIMPath+path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.SCIMHandler().ServeHTTP(rec, req)
	res := scimResult{status: rec.Code}
	if rec.Code == http.StatusNoContent {
		return res
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/scim+json") {
		t.Errorf("%s %s: Content-Type = %q", method, path, ct)
	}
	var raw struct {
		scimResult
		Status any `json:"status"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatalf("%s %s: decode %q: %v", method, path, rec.Body, err)
	}
	raw.status = rec.Code
	return raw.scimResult
}

func mustCallSCIM(t *testing.T, h *Handlers, token, method, path, body string, want int) scimResult {
	t.Helper()
	res := callSCIM(t, h, token, method, path, body)
	if res.status != want {
		t.Fatalf("%s %s %s: status = %d, want %d", method, path, body, res.status, want)
	}
	return res
}

func newSCIMTestHandlers(t *testing.T) (*Handlers, sqlcgen.User, string) {
	t.Helper()
	h, _, users := newOrgTestHandlers(t, RoleOwner)
	return h, users[0], connectDirectory(t, h, users[0])
}

const patchPrefix = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`

func TestSCIMPatch(t *testing.T) {
	const created = `{"externalId":"id-1","userName":"ana@acme.com","displayName":"Ana","emails":[{"value":"ana@acme.com","type":"work","primary":true}],"active":true}`
	tests := []struct {
		name       string
		operation  string
		wantStatus int
		want       func(u scimUser) bool
	}{
		{name: "entra deactivates", operation: `{"op":"Replace","path":"active","value":"False"}`, want: func(u scimUser) bool { return !u.Active && u.DisplayName == "Ana" }},
		{name: "okta deactivates", operation: `{"op":"replace","value":{"active":false}}`, want: func(u scimUser) bool { return !u.Active }},
		{name: "full attribute name", operation: `{"op":"replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:active","value":false}`, want: func(u scimUser) bool { return !u.Active }},
		{name: "entra changes the work email", operation: `{"op":"Add","path":"emails[type eq \"work\"].value","value":"new@acme.com"}`, want: func(u scimUser) bool { return u.Emails[0].Value == "new@acme.com" }},
		{name: "a home email isn't kept", operation: `{"op":"Add","path":"emails[type eq \"home\"].value","value":"new@home.com"}`, want: func(u scimUser) bool { return u.Emails[0].Value == "ana@acme.com" }},
		{name: "dotted keys without a path", operation: `{"op":"Add","value":{"name.givenName":"Ana","name.familyName":"Pop"}}`, want: func(u scimUser) bool { return u.Name.GivenName == "Ana" && u.Name.FamilyName == "Pop" }},
		{name: "remove", operation: `{"op":"Remove","path":"displayName"}`, want: func(u scimUser) bool { return u.DisplayName == "" }},
		{name: "unknown attributes are ignored", operation: `{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"IT"}`, want: func(u scimUser) bool { return u.Active }},
		{name: "active isn't a boolean", operation: `{"op":"replace","path":"active","value":"no idea"}`, wantStatus: http.StatusBadRequest},
		{name: "active can't be removed", operation: `{"op":"remove","path":"active"}`, wantStatus: http.StatusBadRequest},
		{name: "userName can't be removed", operation: `{"op":"remove","path":"userName"}`, wantStatus: http.StatusBadRequest},
		{name: "unknown operation", operation: `{"op":"move","path":"active","value":true}`, wantStatus: http.StatusBadRequest},
		{name: "userName taken", operation: `{"op":"replace","path":"userName","value":"BOB@acme.com"}`, wantStatus: http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _, token := newSCIMTestHandlers(t)
			mustCallSCIM(t, h, token, http.MethodPost, "/Users", `{"externalId":"id-2","userName":"bob@acme.com"}`, http.StatusCreated)
			id := mustCallSCIM(t, h, token, http.MethodPost, "/Users", created, http.StatusCreated).ID
			want := tt.wantStatus
			if want == 0 {
				want = http.StatusOK
			}
			mustCallSCIM(t, h, token, http.MethodPatch, "/Users/"+id, patchPrefix+tt.operation+`]}`, want)
			got := mustCallSCIM(t, h, token, http.MethodGet, "/Users/"+id, "", http.StatusOK).scimUser
			if tt.want == nil {
				if !got.Active || got.UserName != "ana@acme.com" {
					t.Errorf("a refused change was saved: %+v", got)
				}
			} else if !tt.want(got) {
				t.Errorf("user = %+v", got)
			}
		})
	}
}

func TestSCIMListAndDelete(t *testing.T) {
	h, _, token := newSCIMTestHandlers(t)
	ids := map[string]string{}
	for _, name := range []string{"ana", "bob", "eve"} {
		body := `{"externalId":"id-` + name + `","userName":"` + name + `@acme.com","emails":[{"value":"` + name + `@mail.acme.com"}]}`
		ids[name] = mustCallSCIM(t, h, token, http.MethodPost, "/Users", body, http.StatusCreated).ID
	}
	mustCallSCIM(t, h, token, http.MethodPatch, "/Users/"+ids["bob"], patchPrefix+`{"op":"replace","value":{"active":false}}]}`, http.StatusOK)
	mustCallSCIM(t, h, token, http.MethodDelete, "/Users/"+ids["eve"], "", http.StatusNoContent)
	mustCallSCIM(t, h, token, http.MethodGet, "/Users/"+ids["eve"], "", http.StatusNotFound)
	mustCallSCIM(t, h, token, http.MethodDelete, "/Users/"+ids["eve"], "", http.StatusNotFound)

	tests := []struct {
		name      string
		query     string
		wantTotal int
		wantLen   int
		wantCode  int
	}{
		{name: "all, with the inactive one", wantTotal: 2, wantLen: 2},
		{name: "count 0", query: "count=0", wantTotal: 2},
		{name: "second page", query: "startIndex=2&count=1", wantTotal: 2, wantLen: 1},
		{name: "past the end", query: "startIndex=9", wantTotal: 2},
		{name: "userName ignores case", query: "filter=" + url.QueryEscape(`userName eq "ANA@acme.com"`), wantTotal: 1, wantLen: 1},
		{name: "inactive by externalId", query: "filter=" + url.QueryEscape(`externalId eq "id-bob"`), wantTotal: 1, wantLen: 1},
		{name: "email", query: "filter=" + url.QueryEscape(`emails[type eq "work"].value eq "ana@mail.acme.com"`), wantTotal: 1, wantLen: 1},
		{name: "no match", query: "filter=" + url.QueryEscape(`userName eq "nobody"`)},
		{name: "deleted", query: "filter=" + url.QueryEscape(`externalId eq "id-eve"`)},
		{name: "match past the end", query: "startIndex=5&filter=" + url.QueryEscape(`userName eq "ana@acme.com"`), wantTotal: 1},
		{name: "unsupported filter", query: "filter=" + url.QueryEscape(`userName sw "a"`), wantCode: http.StatusBadRequest},
		{name: "bad page", query: "startIndex=x", wantCode: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantCode != 0 {
				mustCallSCIM(t, h, token, http.MethodGet, "/Users?"+tt.query, "", tt.wantCode)
				return
			}
			res := mustCallSCIM(t, h, token, http.MethodGet, "/Users?"+tt.query, "", http.StatusOK)
			if res.TotalResults == nil || *res.TotalResults != tt.wantTotal || res.Resources == nil || len(res.Resources) != tt.wantLen {
				t.Errorf("total = %v, resources = %+v, want %d and %d", res.TotalResults, res.Resources, tt.wantTotal, tt.wantLen)
			}
		})
	}
}

func TestSCIMCreate(t *testing.T) {
	h, _, token := newSCIMTestHandlers(t)
	gone := mustCallSCIM(t, h, token, http.MethodPost, "/Users", `{"externalId":"id-gone","userName":"gone@acme.com"}`, http.StatusCreated)
	mustCallSCIM(t, h, token, http.MethodDelete, "/Users/"+gone.ID, "", http.StatusNoContent)
	mustCallSCIM(t, h, token, http.MethodPost, "/Users", `{"externalId":"id-1","userName":"ana@acme.com"}`, http.StatusCreated)

	tests := []struct {
		name string
		body string
		want int
	}{
		{name: "duplicate userName", body: `{"externalId":"id-2","userName":"Ana@acme.com"}`, want: http.StatusConflict},
		{name: "duplicate externalId", body: `{"externalId":"id-1","userName":"other@acme.com"}`, want: http.StatusConflict},
		{name: "deleted person returns", body: `{"externalId":"id-gone","userName":"gone@acme.com"}`, want: http.StatusCreated},
		{name: "no userName", body: `{"externalId":"id-3"}`, want: http.StatusBadRequest},
		{name: "not JSON", body: `<user/>`, want: http.StatusBadRequest},
		{name: "too large", body: `{"userName":"` + strings.Repeat("a", maxSCIMBodySize) + `"}`, want: http.StatusRequestEntityTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mustCallSCIM(t, h, token, http.MethodPost, "/Users", tt.body, tt.want)
		})
	}
}

func TestSCIMTokens(t *testing.T) {
	h, owner, token := newSCIMTestHandlers(t)
	mustCallSCIM(t, h, token, http.MethodPost, "/Users", `{"userName":"ana@acme.com"}`, http.StatusCreated)

	otherOrg := insertOrg(t, h.queries, "other")
	other := dbtest.CreateUser(t, h.queries.Queries, otherOrg.ID, RoleOwner)
	if err := h.queries.SetDirectoryToken(t.Context(), sqlcgen.SetDirectoryTokenParams{
		OrganizationID: other.OrganizationID, Provider: "oidc", TokenHash: hashDirectoryToken("other-token"),
	}); err != nil {
		t.Fatalf("SetDirectoryToken: %v", err)
	}
	if res := mustCallSCIM(t, h, "other-token", http.MethodGet, "/Users", "", http.StatusOK); *res.TotalResults != 0 {
		t.Errorf("another organization's token lists %d users, want 0", *res.TotalResults)
	}
	mustCallSCIM(t, h, "", http.MethodGet, "/Users", "", http.StatusUnauthorized)
	mustCallSCIM(t, h, "wrong", http.MethodGet, "/ServiceProviderConfig", "", http.StatusUnauthorized)

	replaced := connectDirectory(t, h, owner)
	mustCallSCIM(t, h, token, http.MethodGet, "/Users", "", http.StatusUnauthorized)
	if res := mustCallSCIM(t, h, replaced, http.MethodGet, "/Users", "", http.StatusOK); *res.TotalResults != 1 {
		t.Errorf("a new token lists %d users, want the same 1", *res.TotalResults)
	}
	rec := httptest.NewRecorder()
	h.DeleteDirectory(rec, withTestUser(httptest.NewRequest(http.MethodDelete, "/api/directory", nil), owner))
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteDirectory = %d %s", rec.Code, rec.Body)
	}
	mustCallSCIM(t, h, replaced, http.MethodGet, "/Users", "", http.StatusUnauthorized)
}
