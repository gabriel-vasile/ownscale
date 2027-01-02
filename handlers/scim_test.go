package handlers

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

// connectDirectory turns on SSO auto-join for acme.com in orgID, connects a
// directory as manager and returns its token.
func connectDirectory(t *testing.T, h *Handlers, manager sqlcgen.User) string {
	t.Helper()
	if _, err := h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
		Provider: "oidc1", MatchValue: "acme.com", OrganizationID: manager.OrganizationID, Role: RoleMember,
	}); err != nil && !errors.Is(err, sql.ErrNoRows) {
		t.Fatalf("CreateJoinRule: %v", err)
	}
	rec := httptest.NewRecorder()
	h.CreateDirectoryToken(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/api/directory/token", strings.NewReader(`{"provider":"oidc1"}`)), manager))
	var body struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || rec.Code != http.StatusCreated || body.Token == "" {
		t.Fatalf("CreateDirectoryToken = %d %s", rec.Code, rec.Body)
	}
	return body.Token
}

type scimUser struct {
	ID          string `json:"id"`
	ExternalID  string `json:"externalId"`
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName"`
	Active      bool   `json:"active"`
	Emails      []struct {
		Value string `json:"value"`
	} `json:"emails"`
	// Members is only for groups.
	Members []struct {
		Value string `json:"value"`
	} `json:"members"`
}

type scimResult struct {
	status int
	scimUser
	Detail       string     `json:"detail"`
	TotalResults *int       `json:"totalResults"`
	Resources    []scimUser `json:"Resources"`
}

// createSCIMUser reports the person the login provider knows as id.
func createSCIMUser(t *testing.T, h *Handlers, token, id, userName string) scimUser {
	t.Helper()
	return mustCallSCIM(t, h, token, http.MethodPost, "/Users", userPrefix+`"externalId":"`+id+`","userName":"`+userName+`"}`, http.StatusCreated).scimUser
}

func callSCIM(t *testing.T, h *Handlers, token, method, path, body string) scimResult {
	t.Helper()
	return sendSCIM(t, h, token, httptest.NewRequest(method, SCIMPath+path, strings.NewReader(body)))
}

func sendSCIM(t *testing.T, h *Handlers, token string, req *http.Request) scimResult {
	t.Helper()
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.SCIMHandler().ServeHTTP(rec, req)
	res := scimResult{status: rec.Code}
	if rec.Code == http.StatusNoContent {
		return res
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/scim+json") {
		t.Errorf("%s %s: Content-Type = %q", req.Method, req.URL, ct)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("%s %s: decode %q: %v", req.Method, req.URL, rec.Body, err)
	}
	return res
}

func mustCallSCIM(t *testing.T, h *Handlers, token, method, path, body string, want int) scimResult {
	t.Helper()
	res := callSCIM(t, h, token, method, path, body)
	if res.status != want {
		t.Fatalf("%s %s %s: status = %d %s, want %d", method, path, body, res.status, res.Detail, want)
	}
	return res
}

// newSCIMTestHandlers builds Handlers with an organization whose headscale
// runs, its owner, and the token of its directory.
func newSCIMTestHandlers(t *testing.T) (*Handlers, realOrg, sqlcgen.User, string) {
	t.Helper()
	h, o := newRealOrgTestHandlers(t)
	owner := o.createEmployee(t, h, RoleOwner, "oidc1", "id-owner")
	return h, o, owner, connectDirectory(t, h, owner)
}

const (
	userPrefix  = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],`
	patchPrefix = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`
)

func TestSCIMPatch(t *testing.T) {
	h, _, _, token := newSCIMTestHandlers(t)
	createSCIMUser(t, h, token, "id-bob", "bob@acme.com")
	active := func(u scimUser) bool { return u.Active }
	inactive := func(u scimUser) bool { return !u.Active }
	tests := []struct {
		name      string
		operation string
		// want is nil if the operation must be refused with wantStatus.
		want       func(u scimUser) bool
		wantStatus int
	}{
		{name: "okta deactivates", operation: `{"op":"replace","value":{"active":false}}`, want: inactive},
		{name: "full attribute name", operation: `{"op":"replace","path":"urn:ietf:params:scim:schemas:core:2.0:User:active","value":false}`, want: inactive},
		{name: "path and capitalized operation", operation: `{"op":"Replace","path":"active","value":false}`, want: inactive},
		{name: "the last operation wins", operation: `{"op":"replace","path":"active","value":false},{"op":"replace","path":"active","value":true}`, want: active},
		{name: "userName", operation: `{"op":"replace","path":"userName","value":"new@acme.com"}`, want: func(u scimUser) bool { return u.UserName == "new@acme.com" && u.Active }},
		{name: "externalId can't be removed", operation: `{"op":"remove","path":"externalId"}`, want: func(u scimUser) bool { return u.ExternalID == "id-ana" }},
		{name: "sub-attribute", operation: `{"op":"replace","path":"name.givenName","value":"Ana"}`, want: active},
		{name: "department", operation: `{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department","value":"IT"}`, want: active},
		{name: "full attribute name without a path", operation: `{"op":"replace","value":{"urn:ietf:params:scim:schemas:core:2.0:User:active":false}}`, want: inactive},
		{name: "externalId changed", operation: `{"op":"replace","value":{"externalId":"id-other"}}`, wantStatus: http.StatusBadRequest},
		{name: "microsoft's example with several paths", operation: `{"op":"Add","path":"nickName","value":"Babs"},{"op":"Replace","path":"emails[type eq \"work\"].value","value":"updated@acme.com"},{"op":"Replace","path":"name.familyName","value":"Updated"},{"op":"Replace","path":"active","value":false},{"op":"Replace","path":"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber","value":"1"}`, want: inactive},
		{name: "microsoft's example without a path", operation: `{"op":"replace","path":"emails[type eq \"work\"].value","value":"updated@acme.com"},{"op":"replace","value":{"displayName":"Ana","name.givenName":"Ana","name.familyName":"Updated","active":false,"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:employeeNumber":"1"}}`, want: inactive},
		{name: "unused attributes the library refuses", operation: `{"op":"Add","path":"emails[type eq \"work\"].primary","value":"True"},{"op":"Add","path":"urn:ietf:params:scim:schemas:extension:custom:2.0:User:team","value":"IT"},{"op":"Replace","path":"active","value":false}`, want: inactive},
		{name: "only an attribute the library refuses", operation: `{"op":"replace","value":{"name.givenName":"Ana"}}`, want: active},
		{name: "attributes under a schema", operation: `{"op":"replace","value":{"urn:ietf:params:scim:schemas:core:2.0:User":{"active":false}}}`, wantStatus: http.StatusBadRequest},
		{name: "remove without a path", operation: `{"op":"remove","value":{"displayName":"Ana"}}`, wantStatus: http.StatusBadRequest},
		{name: "no operations", wantStatus: http.StatusBadRequest},
		{name: "active isn't a boolean", operation: `{"op":"replace","path":"active","value":"False"}`, wantStatus: http.StatusBadRequest},
		{name: "active can't be removed", operation: `{"op":"remove","path":"active"}`, wantStatus: http.StatusBadRequest},
		{name: "userName can't be removed", operation: `{"op":"remove","path":"userName"}`, wantStatus: http.StatusBadRequest},
		{name: "unknown operation", operation: `{"op":"move","path":"active","value":true}`, wantStatus: http.StatusBadRequest},
		{name: "userName taken", operation: `{"op":"replace","value":{"active":false,"userName":"BOB@acme.com"}}`, wantStatus: http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			u := createSCIMUser(t, h, token, "id-ana", "ana@acme.com")
			defer func() {
				if err := h.queries.DeleteUser(t.Context(), u.ID); err != nil {
					t.Errorf("DeleteUser: %v", err)
				}
			}()
			want := tt.wantStatus
			if tt.want != nil {
				want = http.StatusOK
			}
			mustCallSCIM(t, h, token, http.MethodPatch, "/Users/"+u.ID, patchPrefix+tt.operation+`]}`, want)
			got := mustCallSCIM(t, h, token, http.MethodGet, "/Users/"+u.ID, "", http.StatusOK).scimUser
			if tt.want == nil {
				if !got.Active || got.UserName != "ana@acme.com" || got.ExternalID != "id-ana" {
					t.Errorf("a refused change was saved: %+v", got)
				}
			} else if !tt.want(got) {
				t.Errorf("user = %+v", got)
			}
		})
	}
}

func TestSCIMReplace(t *testing.T) {
	tests := []struct {
		name       string
		body       string
		wantStatus int
		wantActive bool
	}{
		{name: "externalId left out", body: `"userName":"ana","active":false}`, wantStatus: http.StatusOK},
		{name: "externalId null", body: `"userName":"ana","externalId":null,"active":false}`, wantStatus: http.StatusOK},
		{name: "active left out", body: `"userName":"ana"}`, wantStatus: http.StatusOK, wantActive: true},
		{name: "unknown attributes", body: `"userName":"ana","active":false,"shoeSize":42}`, wantStatus: http.StatusOK},
		{name: "externalId changed", body: `"userName":"ana","externalId":"id-2","active":false}`, wantStatus: http.StatusBadRequest, wantActive: true},
	}
	h, _, _, token := newSCIMTestHandlers(t)
	for i, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			externalID := "id-ana" + strconv.Itoa(i)
			u := createSCIMUser(t, h, token, externalID, "ana")
			mustCallSCIM(t, h, token, http.MethodPut, "/Users/"+u.ID, userPrefix+tt.body, tt.wantStatus)
			got := mustCallSCIM(t, h, token, http.MethodGet, "/Users/"+u.ID, "", http.StatusOK)
			if got.Active != tt.wantActive || got.ExternalID != externalID {
				t.Errorf("user = %+v", got.scimUser)
			}
			mustCallSCIM(t, h, token, http.MethodDelete, "/Users/"+u.ID, "", http.StatusNoContent)
		})
	}
}

func TestSCIMListAndDelete(t *testing.T) {
	h, _, _, token := newSCIMTestHandlers(t)
	ids := map[string]string{}
	for _, name := range []string{"ana", "bob", "eve"} {
		ids[name] = createSCIMUser(t, h, token, "id-"+name, name+"@acme.com").ID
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
		{name: "by id", query: "filter=" + url.QueryEscape(`id eq "`+ids["ana"]+`"`), wantTotal: 1, wantLen: 1},
		{name: "no match", query: "filter=" + url.QueryEscape(`userName eq "nobody"`)},
		{name: "deleted", query: "filter=" + url.QueryEscape(`externalId eq "id-eve"`)},
		{name: "member it never listed", query: "filter=" + url.QueryEscape(`externalId eq "id-owner"`)},
		{name: "match past the end", query: "startIndex=5&filter=" + url.QueryEscape(`userName eq "ana@acme.com"`), wantTotal: 1},
		{name: "unsupported attribute", query: "filter=" + url.QueryEscape(`title eq "x"`), wantCode: http.StatusBadRequest},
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
	h, o, _, token := newSCIMTestHandlers(t)
	createSCIMUser(t, h, token, "id-1", "ana@acme.com")
	gone := o.createEmployee(t, h, RoleMember, "oidc1", "id-gone")
	createSCIMUser(t, h, token, "id-gone", "gone@acme.com")
	mustCallSCIM(t, h, token, http.MethodDelete, "/Users/"+gone.ID, "", http.StatusNoContent)
	elsewhere := insertUser(t, h.queries)
	waiting := o.insertMember(t, h, sqlcgen.CreateUserParams{
		ID: "waiting", Role: RoleMember, Provider: "oidc1", ProviderUserID: "id-waiting", Email: "waiting@acme.com", PendingApproval: 1,
	})

	tests := []struct {
		name string
		body string
		want int
		// wantID is the member who must be taken over, if any.
		wantID    string
		wantName  string
		wantEmail string
	}{
		{name: "new", body: `"externalId":"id-new","userName":"new","name":{"givenName":"New","familyName":"Person"},"emails":[{"value":"other@acme.com"},{"value":"new@acme.com","primary":true}],"groups":[],"locale":"en"}`, want: http.StatusCreated, wantName: "New Person", wantEmail: "new@acme.com"},
		{name: "manager as text", body: `"externalId":"id-text","userName":"text","active":true,"emails":[{"type":"work","value":"text@acme.com"}],"urn:ietf:params:scim:schemas:extension:enterprise:2.0:User":{"manager":"id-boss"}}`, want: http.StatusCreated, wantEmail: "text@acme.com"},
		{name: "waiting for approval", body: `"externalId":"id-waiting","userName":"waiting"}`, want: http.StatusCreated, wantID: waiting.ID, wantEmail: "waiting@acme.com"},
		{name: "deleted person returns", body: `"externalId":"id-gone","userName":"gone@acme.com"}`, want: http.StatusCreated, wantID: gone.ID, wantEmail: gone.Email},
		{name: "duplicate userName", body: `"externalId":"id-2","userName":"Ana@acme.com"}`, want: http.StatusConflict},
		{name: "duplicate externalId", body: `"externalId":"id-1","userName":"other@acme.com"}`, want: http.StatusConflict},
		{name: "in another organization", body: `"externalId":"` + elsewhere.ProviderUserID + `","userName":"elsewhere"}`, want: http.StatusConflict},
		{name: "no userName", body: `"externalId":"id-3"}`, want: http.StatusBadRequest},
		{name: "no externalId", body: `"userName":"nobody"}`, want: http.StatusBadRequest},
		{name: "not JSON", body: `<user/>`, want: http.StatusBadRequest},
		{name: "too large", body: `"externalId":"id-4","userName":"` + strings.Repeat("a", maxSCIMBodySize) + `"}`, want: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := mustCallSCIM(t, h, token, http.MethodPost, "/Users", userPrefix+tt.body, tt.want)
			if tt.want != http.StatusCreated {
				return
			}
			u := getUser(t, h, res.ID)
			if u.OrganizationID != o.org.ID || u.Role != RoleMember || u.PendingApproval != 0 || u.Suspended != 0 || u.Name != tt.wantName || u.Email != tt.wantEmail {
				t.Errorf("member = %+v", u)
			}
			if tt.wantID != "" && u.ID != tt.wantID {
				t.Errorf("created %s, want %s taken over", u.ID, tt.wantID)
			}
			o.headscaleUser(t, u.HeadscaleUserID)
		})
	}
	if u := getUser(t, h, elsewhere.ID); u.DirectoryUserName != "" || u.OrganizationID != elsewhere.OrganizationID {
		t.Errorf("another organization's member changed: %+v", u)
	}
}

func TestSCIMTokens(t *testing.T) {
	h, _, owner, token := newSCIMTestHandlers(t)
	ana := createSCIMUser(t, h, token, "id-ana", "ana@acme.com")

	other := insertUser(t, h.queries)
	if err := h.queries.SetDirectoryToken(t.Context(), sqlcgen.SetDirectoryTokenParams{
		OrganizationID: other.OrganizationID, Provider: "oidc1", TokenHash: hashDirectoryToken("other-token"),
	}); err != nil {
		t.Fatalf("SetDirectoryToken: %v", err)
	}
	if res := mustCallSCIM(t, h, "other-token", http.MethodGet, "/Users", "", http.StatusOK); *res.TotalResults != 0 {
		t.Errorf("another organization's token lists %d users, want 0", *res.TotalResults)
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		mustCallSCIM(t, h, "other-token", method, "/Users/"+ana.ID, "", http.StatusNotFound)
	}
	mustCallSCIM(t, h, "other-token", http.MethodPut, "/Users/"+ana.ID, userPrefix+`"userName":"ana","active":false}`, http.StatusNotFound)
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

// recordedSCIM is a request in testdata/scim, see the README there.
type recordedSCIM struct {
	Method      string          `json:"method"`
	Path        string          `json:"path"`
	UserAgent   string          `json:"userAgent"`
	ContentType string          `json:"contentType"`
	Body        json.RawMessage `json:"body"`
	Status      int             `json:"status"`
	WantUsers   *int            `json:"wantUsers"`
	WantActive  *bool           `json:"wantActive"`
	// WantUserName is ana@acme.com if left out.
	WantUserName string `json:"wantUserName"`
}

// TestSCIMRecorded replays what identity providers sent.
func TestSCIMRecorded(t *testing.T) {
	tests := []struct {
		file       string
		provider   string
		externalID string
		// owner is whether the person owns the organization and is already listed.
		owner bool
	}{
		{file: "entra.json", provider: "microsoft", externalID: "5e0a1c5e-0000-4000-8000-00000000000a"},
		{file: "entra_attributes.json", provider: "microsoft", externalID: "5e0a1c5e-0000-4000-8000-00000000000b"},
		{file: "entra_blocked.json", provider: "microsoft", externalID: "5e0a1c5e-0000-4000-8000-00000000000c"},
		{file: "entra_username.json", provider: "microsoft", externalID: "5e0a1c5e-0000-4000-8000-00000000000d"},
		{file: "google.json", provider: "google", externalID: "103000000000000000002"},
		{file: "google_test_button.json", provider: "google", externalID: "103000000000000000001"},
		{file: "okta.json", provider: "oidc1", externalID: "00u1abcdefGHIJklm698"},
		{file: "okta_owner.json", provider: "oidc1", externalID: "00u1owneraGHIJklm698", owner: true},
	}
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join("testdata", "scim", tt.file))
			if err != nil {
				t.Fatal(err)
			}
			var requests []recordedSCIM
			if err := json.Unmarshal(data, &requests); err != nil {
				t.Fatal(err)
			}
			h, o := newRealOrgTestHandlers(t)
			const token = "recorded"
			if err := h.queries.SetDirectoryToken(t.Context(), sqlcgen.SetDirectoryTokenParams{
				OrganizationID: o.org.ID, Provider: tt.provider, TokenHash: hashDirectoryToken(token),
			}); err != nil {
				t.Fatalf("SetDirectoryToken: %v", err)
			}
			var id string
			if tt.owner {
				o.createEmployee(t, h, RoleOwner, tt.provider, tt.externalID)
				id = createSCIMUser(t, h, token, tt.externalID, "ana@acme.com").ID
			}
			for i, r := range requests {
				req := httptest.NewRequest(r.Method, SCIMPath+strings.ReplaceAll(r.Path, "{id}", id),
					strings.NewReader(strings.ReplaceAll(string(r.Body), "{id}", id)))
				req.Header.Set("User-Agent", r.UserAgent)
				if r.ContentType != "" {
					req.Header.Set("Content-Type", r.ContentType)
				}
				res := sendSCIM(t, h, token, req)
				if res.status != r.Status {
					t.Fatalf("request %d, %s %s: status = %d %s, want %d", i, r.Method, r.Path, res.status, res.Detail, r.Status)
				}
				if res.status == http.StatusCreated {
					id = res.ID
				}
				if r.Method == http.MethodDelete {
					if _, err := h.queries.GetUserByID(t.Context(), id); !errors.Is(err, sql.ErrNoRows) {
						t.Errorf("request %d, %s %s: GetUserByID: %v, want the unused account deleted", i, r.Method, r.Path, err)
					}
				}
				if r.WantUsers != nil && len(res.Resources) != *r.WantUsers {
					t.Errorf("request %d, %s %s: found %d users, want %d", i, r.Method, r.Path, len(res.Resources), *r.WantUsers)
				}
				if r.WantActive == nil {
					continue
				}
				u := getUser(t, h, id)
				if u.ProviderUserID != tt.externalID || u.DirectoryUserName != cmp.Or(r.WantUserName, "ana@acme.com") {
					t.Errorf("request %d, %s %s: member = %+v", i, r.Method, r.Path, u)
				}
				if inactive := boolToInt64(!*r.WantActive); u.DirectoryInactive != inactive || u.Suspended != inactive {
					t.Errorf("request %d, %s %s: inactive = %d, suspended = %d, want %d", i, r.Method, r.Path, u.DirectoryInactive, u.Suspended, inactive)
				}
			}
		})
	}
}
