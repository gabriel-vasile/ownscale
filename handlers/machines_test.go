package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"
	"github.com/oapi-codegen/nullable"
	"github.com/rs/xid"
	"github.com/tailscale/hujson"

	dbpkg "github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/funnelproxy"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/hscl/hstest"
)

// fakeHeadscaleClients stands in for orgs.Service's running headscale
// instances, returning a client for a fake headscale API.
type fakeHeadscaleClients struct {
	client *hscl.Client
	err    error
}

func (f fakeHeadscaleClients) Ensure(context.Context, string) (*hscl.Client, error) {
	if f.err != nil {
		return nil, f.err
	}
	return f.client, nil
}

// v0 is the path prefix of headscale's management API.
const v0 = "/api/headscale/v0"

// fakeNode is a node of headscale's API v0 owned by user, for fakes.
func fakeNode(id, name string, user clientv0.OwnerUser, online bool) clientv0.Node {
	return clientv0.Node{
		Id:                 id,
		Name:               name,
		Hostname:           name,
		Owner:              nullable.NewNullableWithValue(clientv0.Owner{User: nullable.NewNullableWithValue(user)}),
		ConnectedToControl: online,
		Approved:           true,
		Created:            time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC),
	}
}

// recordRequests calls next, recording in requests each request with a
// copy of its body.
func recordRequests(requests *[]*http.Request, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(bytes.NewReader(body))
		recorded := r.Clone(context.Background())
		recorded.Body = io.NopCloser(bytes.NewReader(body))
		*requests = append(*requests, recorded)
		next.ServeHTTP(w, r)
	})
}

// requestBody returns the body of a request recordRequests recorded.
func requestBody(t *testing.T, r *http.Request) string {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// newFakeHeadscaleServer builds a fake implementing enough of
// headscale's management API to exercise the /api/machines handlers, and
// a *hscl.Client pointed at it. The returned *string is the
// in-memory ACL policy GetPolicy/SetPolicy serve/mutate, starting out with
// no "tagOwners" section (matching a freshly provisioned org).
func newFakeHeadscaleServer(t *testing.T) (*hscl.Client, *[]*http.Request, *string, *[]string) {
	t.Helper()
	var requests []*http.Request
	policy := `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`
	var lastTags []string

	alice := clientv0.OwnerUser{Id: "1", Name: "alice"}
	node1 := fakeNode("1", "node1", alice, true)
	node1.Addresses = []string{"100.64.0.1"}
	node1.Owner = nullable.NewNullableWithValue(clientv0.Owner{User: nullable.NewNullableWithValue(alice), Tags: []string{"tag:server"}})
	node1.EnabledRoutes = []string{"10.0.0.0/24"}
	node1.AdvertisedRoutes = []string{"10.0.0.0/24"}
	node1.Os = "linux"
	node1.ClientVersion = "1.80.0"
	node2 := fakeNode("2", "funnel-acme", clientv0.OwnerUser{Id: "2", Name: funnelproxy.AgentHeadscaleUserName}, false)
	node2.Addresses = []string{"100.64.0.2"}
	node2.Expiry = nullable.NewNullableWithValue(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))
	node2.Expired = true
	nodes := map[string]clientv0.Node{"1": node1, "2": node2}

	created := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	key := clientv0.AuthKey{
		Id:      "1",
		Prefix:  "existing",
		Owner:   nullable.NewNullableWithValue(clientv0.Owner{User: nullable.NewNullableWithValue(alice)}),
		Created: nullable.NewNullableWithValue(created),
		Expiry:  nullable.NewNullableWithValue(time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)),
		State:   clientv0.AuthKeyStateValid,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET "+v0+"/nodes", func(w http.ResponseWriter, r *http.Request) {
		hstest.Answer(w, http.StatusOK, clientv0.NodeList{Nodes: []clientv0.Node{node1, node2}})
	})
	mux.HandleFunc(v0+"/nodes/{id}", func(w http.ResponseWriter, r *http.Request) {
		node, ok := nodes[r.PathValue("id")]
		if !ok {
			hstest.Problem(w, http.StatusNotFound, clientv0.ProblemCodeNotFound, "node not found")
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		hstest.Answer(w, http.StatusOK, node)
	})
	mux.HandleFunc("PUT "+v0+"/nodes/1/tags", func(w http.ResponseWriter, r *http.Request) {
		var body clientv0.SetNodeTagsBody
		_ = json.NewDecoder(r.Body).Decode(&body)
		lastTags = body.Tags
		hstest.Answer(w, http.StatusOK, node1)
	})
	mux.HandleFunc("PUT "+v0+"/nodes/1/routes", func(w http.ResponseWriter, r *http.Request) {
		hstest.Answer(w, http.StatusOK, node1)
	})
	mux.HandleFunc("POST "+v0+"/nodes/1/expire", func(w http.ResponseWriter, r *http.Request) {
		hstest.Answer(w, http.StatusOK, node1)
	})
	mux.HandleFunc("GET "+v0+"/users", func(w http.ResponseWriter, r *http.Request) {
		hstest.Answer(w, http.StatusOK, clientv0.UserList{Users: []clientv0.User{
			{Id: "1", Name: "alice", Email: "alice@example.com", Created: created},
			{Id: "2", Name: "bob", Email: "bob@example.com", Created: created},
		}})
	})
	mux.HandleFunc("POST "+v0+"/users", func(w http.ResponseWriter, r *http.Request) {
		hstest.Answer(w, http.StatusCreated, clientv0.User{Id: "3", Name: "new-user", Created: created})
	})
	mux.HandleFunc(v0+"/users/{id}", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			hstest.Answer(w, http.StatusOK, clientv0.DeletedUser{})
			return
		}
		hstest.Answer(w, http.StatusOK, clientv0.User{Id: r.PathValue("id"), Created: created})
	})
	mux.HandleFunc(v0+"/policy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			var body clientv0.SetPolicyBody
			_ = json.NewDecoder(r.Body).Decode(&body)
			if r.URL.Query().Get("dryRun") != "true" {
				policy = body.Policy
			}
		}
		hstest.Answer(w, http.StatusOK, clientv0.Policy{Mode: "database", Policy: policy})
	})
	mux.HandleFunc("GET "+v0+"/auth-keys", func(w http.ResponseWriter, r *http.Request) {
		hstest.Answer(w, http.StatusOK, clientv0.AuthKeyList{AuthKeys: []clientv0.AuthKey{key}})
	})
	mux.HandleFunc("POST "+v0+"/auth-keys", func(w http.ResponseWriter, r *http.Request) {
		hstest.Answer(w, http.StatusCreated, clientv0.CreatedAuthKey{
			Id:       "2",
			Key:      "hskey-auth-newkey-secret",
			Prefix:   "newkey",
			Owner:    nullable.NewNullableWithValue(clientv0.Owner{Tags: []string{"tag:server"}}),
			Reusable: true,
			Created:  nullable.NewNullableWithValue(time.Date(2024, 3, 1, 0, 0, 0, 0, time.UTC)),
			Expiry:   nullable.NewNullableWithValue(time.Date(2024, 6, 1, 0, 0, 0, 0, time.UTC)),
			State:    clientv0.AuthKeyStateValid,
		})
	})
	mux.HandleFunc("DELETE "+v0+"/auth-keys/{id}", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST "+v0+"/auth-requests/{id}/register", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("id") == "hskey-authreq-failme00000000000000000000" {
			hstest.Problem(w, http.StatusInternalServerError, clientv0.ProblemCodeInternal, "registration key not found")
			return
		}
		var body clientv0.RegisterAuthRequestBody
		_ = json.NewDecoder(r.Body).Decode(&body)
		hstest.Answer(w, http.StatusCreated, fakeNode("4", "new-machine", clientv0.OwnerUser{Id: body.UserId}, false))
	})

	client := hscl.NewUnix(hstest.Socket(t, recordRequests(&requests, mux)))
	return client, &requests, &policy, &lastTags
}

// activeOrgUser inserts the owner of a new active organization and points
// h.hs at a fake headscale, for RequireHeadscaleClient. Returns the user, a
// client for handlers called without the middleware to attach via
// withHeadscaleClient, and the recorded requests slice.
func activeOrgUser(t *testing.T, h *Handlers, queries *dbpkg.TxQueries) (sqlcgen.User, *hscl.Client, *[]*http.Request) {
	t.Helper()
	user, client, requests, _, _ := activeOrgUserWithPolicy(t, h, queries)
	return user, client, requests
}

// activeOrgUserWithPolicy is activeOrgUser plus a pointer to the fake
// server's in-memory ACL policy and to the tags from the most recent
// .../tags request, for tests exercising SetMachineTags's normalization
// and tagOwners auto-provisioning.
func activeOrgUserWithPolicy(t *testing.T, h *Handlers, queries *dbpkg.TxQueries) (sqlcgen.User, *hscl.Client, *[]*http.Request, *string, *[]string) {
	t.Helper()
	user := insertUser(t, queries)

	client, requests, policy, lastTags := newFakeHeadscaleServer(t)
	h.hs = fakeHeadscaleClients{client: client}

	return user, client, requests, policy, lastTags
}

// TestAssignableUsers checks which members ListMachines and ListAuthKeys
// offer for registering machines and creating keys.
func TestAssignableUsers(t *testing.T) {
	endpoints := []struct {
		name    string
		handler func(*Handlers) http.HandlerFunc
	}{
		{"machines", func(h *Handlers) http.HandlerFunc { return h.ListMachines }},
		{"auth keys", func(h *Handlers) http.HandlerFunc { return h.ListAuthKeys }},
	}
	for _, ep := range endpoints {
		t.Run(ep.name, func(t *testing.T) {
			h, org, users := newOrgTestHandlers(t, RoleOwner, RoleMember)
			owner, member := users[0], users[1]
			client, _, _, _ := newFakeHeadscaleServer(t)

			for _, tc := range []struct {
				caller sqlcgen.User
				want   []string
			}{
				{owner, []string{owner.ID, member.ID}},
				{member, []string{member.ID}},
			} {
				req := withTestUser(httptest.NewRequest(http.MethodGet, "/", nil), tc.caller)
				rec := httptest.NewRecorder()
				ep.handler(h)(rec, withHeadscaleContext(req, client, org))

				if rec.Code != http.StatusOK {
					t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
				}
				var body struct {
					AssignableUsers []assignableUser `json:"assignableUsers"`
				}
				if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
					t.Fatalf("decode: %v", err)
				}
				var got []string
				for _, u := range body.AssignableUsers {
					got = append(got, u.ID)
				}
				if !slices.Equal(got, tc.want) {
					t.Errorf("%s: assignableUsers = %v, want %v", tc.caller.Role, got, tc.want)
				}
			}
		})
	}
}

func TestListMachinesReturnsNodesAndUsers(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, _ := activeOrgUser(t, h, queries)

	req := withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodGet, "/api/machines", nil), user), client)
	rec := httptest.NewRecorder()
	h.ListMachines(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Machines []machineResponse `json:"machines"`
		Users    []hscl.User       `json:"users"`
		Total    int               `json:"total"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.Total != 2 || len(body.Machines) != 2 {
		t.Errorf("got %d/%d machines, want 2/2", len(body.Machines), body.Total)
	}
	if len(body.Users) != 2 {
		t.Errorf("got %d users, want 2", len(body.Users))
	}
	if body.Machines[0].Internal {
		t.Errorf("first machine should not be a funnel machine")
	}
	if !body.Machines[1].Internal {
		t.Errorf("second machine should be a funnel machine")
	}
}

func TestListMachinesFiltersByQUserStatus(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, _ := activeOrgUser(t, h, queries)

	cases := []struct {
		name      string
		qs        string
		wantCount int
		wantIDs   []string
	}{
		{"q matches name", "q=node1", 1, []string{"1"}},
		{"q matches IP", "q=100.64.0.2", 1, []string{"2"}},
		{"q matches tag without prefix", "q=server", 1, []string{"1"}},
		{"q matches full tag", "q=tag%3Aserver", 1, []string{"1"}},
		{"q matches partial tag ignoring case", "q=ErV", 1, []string{"1"}},
		{"tag match respects status", "q=server&status=expired", 0, nil},
		{"user filter", "user=alice", 1, []string{"1"}},
		{"status online", "status=online", 1, []string{"1"}},
		{"status expired", "status=expired", 1, []string{"2"}},
		{"no filters", "", 2, []string{"1", "2"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodGet, "/api/machines?"+tc.qs, nil), user), client)
			rec := httptest.NewRecorder()
			h.ListMachines(rec, req)

			var body struct {
				Machines []hscl.Node `json:"machines"`
			}
			if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
				t.Fatalf("decode: %v", err)
			}
			if len(body.Machines) != tc.wantCount {
				t.Fatalf("got %d machines, want %d", len(body.Machines), tc.wantCount)
			}
			for i, id := range tc.wantIDs {
				if body.Machines[i].ID != id {
					t.Errorf("machine[%d].ID = %q, want %q", i, body.Machines[i].ID, id)
				}
			}
		})
	}
}

func withPathValue(req *http.Request, key, value string) *http.Request {
	req.SetPathValue(key, value)
	return req
}

func TestRenameMachine(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, requests := activeOrgUser(t, h, queries)

	body := strings.NewReader(`{"name":"new-name"}`)
	req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/machines/1/rename", body), user), client), "id", "1")
	rec := httptest.NewRecorder()
	h.RenameMachine(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	last := (*requests)[len(*requests)-1]
	if last.Method != http.MethodPatch || last.URL.Path != v0+"/nodes/1" || requestBody(t, last) != `{"name":"new-name"}` {
		t.Errorf("unexpected upstream request: %s %s", last.Method, last.URL.Path)
	}
}

func TestRenameMachineRejectsInvalidName(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"empty", `{"name":""}`},
		{"space and punctuation", `{"name":"Bad Name_!"}`},
		{"leading hyphen", `{"name":"-name"}`},
		{"too long", `{"name":"` + strings.Repeat("a", 64) + `"}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, queries := newTestHandlers(t)
			user, client, requests := activeOrgUser(t, h, queries)
			before := len(*requests)

			req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/machines/1/rename", strings.NewReader(tt.body)), user), client), "id", "1")
			rec := httptest.NewRecorder()
			h.RenameMachine(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
			}
			for _, r := range (*requests)[before:] {
				if r.Method == http.MethodPatch {
					t.Errorf("invalid name reached headscale: %s %s", r.Method, r.URL.Path)
				}
			}
		})
	}
}

// TestSetMachineTagsNormalization covers normalizeTags: the frontend's
// dialog claims it adds the "tag:" prefix automatically, so the backend
// must actually do it (defense in depth for any API caller), regardless of
// case, whitespace, or duplicate/empty entries.
func TestSetMachineTagsNormalization(t *testing.T) {
	tests := []struct {
		name     string
		input    []string
		wantTags []string
	}{
		{"already prefixed", []string{"tag:a", "tag:b"}, []string{"tag:a", "tag:b"}},
		{"missing prefix is added", []string{"a", "tag:b"}, []string{"tag:a", "tag:b"}},
		{"whitespace and case are normalized", []string{" Tag:A ", "B"}, []string{"tag:a", "tag:b"}},
		{"empty and duplicate entries are dropped", []string{"a", "tag:a", "", "  "}, []string{"tag:a"}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, queries := newTestHandlers(t)
			user, client, requests, _, lastTags := activeOrgUserWithPolicy(t, h, queries)

			payload, err := json.Marshal(map[string][]string{"tags": tt.input})
			if err != nil {
				t.Fatalf("json.Marshal: %v", err)
			}
			req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/machines/1/tags", bytes.NewReader(payload)), user), client), "id", "1")
			rec := httptest.NewRecorder()
			h.SetMachineTags(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
			}
			var tagsReqSeen bool
			for _, r := range *requests {
				if strings.HasSuffix(r.URL.Path, "/tags") {
					tagsReqSeen = true
				}
			}
			if !tagsReqSeen {
				t.Fatal("no request sent to .../tags")
			}
			if !slices.Equal(*lastTags, tt.wantTags) {
				t.Errorf("tags sent to headscale = %v, want %v", *lastTags, tt.wantTags)
			}
		})
	}
}

// TestSetMachineTagsProvisionsTagOwners covers ensureTagOwners: headscale
// rejects any tag missing from the ACL policy's tagOwners map (see
// hscontrol/state.State.SetNodeTags in headscale's source), and ownscale's
// seeded default policy never declares any tag -- so the handler must add
// missing tags to tagOwners itself before calling SetTags.
func TestSetMachineTagsProvisionsTagOwners(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, _, policy, _ := activeOrgUserWithPolicy(t, h, queries)

	if strings.Contains(*policy, "tagOwners") {
		t.Fatalf("test fixture precondition failed: policy already has tagOwners: %s", *policy)
	}

	body := strings.NewReader(`{"tags":["tag:server"]}`)
	req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/machines/1/tags", body), user), client), "id", "1")
	rec := httptest.NewRecorder()
	h.SetMachineTags(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}

	var parsed struct {
		TagOwners map[string][]string `json:"tagOwners"`
	}
	if err := json.Unmarshal([]byte(*policy), &parsed); err != nil {
		t.Fatalf("policy sent to SetPolicy is not valid JSON: %v: %s", err, *policy)
	}
	owners, ok := parsed.TagOwners["tag:server"]
	if !ok || len(owners) == 0 {
		t.Fatalf("policy tagOwners missing/empty entry for tag:server: %+v", parsed.TagOwners)
	}
}

// TestSetMachineTagsSkipsPolicyUpdateWhenTagAlreadyOwned covers the case
// where every requested tag is already declared: ensureTagOwners must not
// call SetPolicy needlessly.
func TestSetMachineTagsSkipsPolicyUpdateWhenTagAlreadyOwned(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, requests, policy, _ := activeOrgUserWithPolicy(t, h, queries)
	*policy = `{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}],"tagOwners":{"tag:server":["alice"]}}`

	body := strings.NewReader(`{"tags":["tag:server"]}`)
	req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/machines/1/tags", body), user), client), "id", "1")
	rec := httptest.NewRecorder()
	h.SetMachineTags(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	for _, r := range *requests {
		if r.URL.Path == v0+"/policy" && r.Method == http.MethodPut {
			t.Fatal("SetPolicy should not be called when every tag is already in tagOwners")
		}
	}
}

// TestSetMachineTagsPreservesPolicyCommentsAndFormatting covers the actual
// bug: ensureTagOwners used to decode the policy into a map and re-encode
// it, which silently dropped comments and reordered/reformatted everything.
// It must now only patch in the new tagOwners entry, leaving the rest of
// the HuJSON document byte-for-byte untouched.
func TestSetMachineTagsPreservesPolicyCommentsAndFormatting(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, _, policy, _ := activeOrgUserWithPolicy(t, h, queries)
	original := "{\n" +
		"  // keep this comment\n" +
		"  \"acls\": [\n" +
		"    {\"action\": \"accept\", \"src\": [\"*\"], \"dst\": [\"*:*\"]},\n" +
		"  ],\n" +
		"}\n"
	*policy = original

	body := strings.NewReader(`{"tags":["tag:server"]}`)
	req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/machines/1/tags", body), user), client), "id", "1")
	rec := httptest.NewRecorder()
	h.SetMachineTags(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(*policy, "// keep this comment") {
		t.Fatalf("policy sent to SetPolicy dropped the original comment: %s", *policy)
	}
	if !strings.Contains(*policy, `"action": "accept"`) {
		t.Fatalf("policy sent to SetPolicy reformatted the original acls entry: %s", *policy)
	}
	var parsed struct {
		TagOwners map[string][]string `json:"tagOwners"`
	}
	standardized, err := hujson.Standardize([]byte(*policy))
	if err != nil {
		t.Fatalf("policy sent to SetPolicy is not valid HuJSON: %v: %s", err, *policy)
	}
	if err := json.Unmarshal(standardized, &parsed); err != nil {
		t.Fatalf("policy sent to SetPolicy is not valid JSON: %v: %s", err, *policy)
	}
	if owners := parsed.TagOwners["tag:server"]; len(owners) == 0 {
		t.Fatalf("policy tagOwners missing/empty entry for tag:server: %+v", parsed.TagOwners)
	}
}

func TestSetMachineRoutes(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, requests := activeOrgUser(t, h, queries)

	body := strings.NewReader(`{"routes":["10.0.0.0/24"]}`)
	req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/machines/1/routes", body), user), client), "id", "1")
	rec := httptest.NewRecorder()
	h.SetMachineRoutes(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	last := (*requests)[len(*requests)-1]
	if last.Method != http.MethodPut || last.URL.Path != v0+"/nodes/1/routes" {
		t.Errorf("unexpected upstream request path: %s", last.URL.Path)
	}
}

func TestExpireMachine(t *testing.T) {
	future := time.Now().Add(24 * time.Hour).UTC().Format(time.RFC3339)
	tests := []struct {
		name     string
		body     string
		wantCode int
		wantReq  string // method, path and body of the request to headscale
	}{
		{"no body expires now", "", http.StatusOK, "POST " + v0 + "/nodes/1/expire "},
		{"mode now", `{"mode":"now"}`, http.StatusOK, "POST " + v0 + "/nodes/1/expire "},
		{"disable", `{"mode":"disable"}`, http.StatusOK, "PATCH " + v0 + `/nodes/1 {"expiry":null}`},
		{"enable", `{"mode":"enable","expiry":"` + future + `"}`, http.StatusOK, "PATCH " + v0 + `/nodes/1 {"expiry":"` + future + `"}`},
		{"enable without expiry", `{"mode":"enable"}`, http.StatusBadRequest, ""},
		{"enable in the past", `{"mode":"enable","expiry":"2020-01-01T00:00:00Z"}`, http.StatusBadRequest, ""},
		{"unknown mode", `{"mode":"later"}`, http.StatusBadRequest, ""},
		{"invalid json", `{`, http.StatusBadRequest, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, queries := newTestHandlers(t)
			user, client, requests := activeOrgUser(t, h, queries)
			var body io.Reader
			if tt.body != "" {
				body = strings.NewReader(tt.body)
			}
			req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodPost, "/api/machines/1/expire", body), user), client), "id", "1")
			rec := httptest.NewRecorder()
			h.ExpireMachine(rec, req)

			if rec.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantCode, rec.Body.String())
			}
			if tt.wantReq == "" {
				return
			}
			last := (*requests)[len(*requests)-1]
			if got := last.Method + " " + last.URL.Path + " " + requestBody(t, last); got != tt.wantReq {
				t.Errorf("upstream request = %s, want %s", got, tt.wantReq)
			}
		})
	}
}

func TestDeleteMachine(t *testing.T) {
	h, queries := newTestHandlers(t)
	user, client, requests := activeOrgUser(t, h, queries)

	route, err := queries.CreateFunnelRoute(t.Context(), sqlcgen.CreateFunnelRouteParams{
		ID:             xid.New().String(),
		OrganizationID: user.OrganizationID,
		Label:          "web",
		TargetNodeID:   "2",
		TargetPort:     8080,
		CreatedBy:      sql.NullString{String: user.ID, Valid: true},
	})
	if err != nil {
		t.Fatalf("CreateFunnelRoute: %v", err)
	}

	req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodDelete, "/api/machines/1", nil), user), client), "id", "1")
	rec := httptest.NewRecorder()
	h.DeleteMachine(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	last := (*requests)[len(*requests)-1]
	if last.Method != http.MethodDelete {
		t.Errorf("expected DELETE upstream, got %s", last.Method)
	}

	// Node "1" is owned by "alice" (not the funnel user), so deleting it
	// must not touch the org's funnel routes.
	remaining, err := queries.ListFunnelRoutesByOrg(t.Context(), user.OrganizationID)
	if err != nil {
		t.Fatalf("ListFunnelRoutesByOrg: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ID != route.ID {
		t.Errorf("got %d funnel routes after deleting a normal machine, want the original route untouched", len(remaining))
	}
}

func TestDeleteMachineCascadesFunnelRoutesForInternalMachine(t *testing.T) {
	h, org, users := newOrgTestHandlers(t, RoleOwner)
	queries, user := h.queries, users[0]

	alice := clientv0.OwnerUser{Id: "1", Name: "alice"}
	funnel := fakeNode("2", "funnel-acme", clientv0.OwnerUser{Id: "2", Name: funnelproxy.AgentHeadscaleUserName}, true)
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+v0+"/nodes", func(w http.ResponseWriter, r *http.Request) {
		hstest.Answer(w, http.StatusOK, clientv0.NodeList{Nodes: []clientv0.Node{fakeNode("1", "node1", alice, true), funnel}})
	})
	var deletedNodeID string
	mux.HandleFunc(v0+"/nodes/2", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			hstest.Answer(w, http.StatusOK, funnel)
			return
		}
		deletedNodeID = "2"
		w.WriteHeader(http.StatusNoContent)
	})
	client := hscl.NewUnix(hstest.Socket(t, mux))
	h.hs = fakeHeadscaleClients{client: client}

	for _, label := range []string{"web", "admin"} {
		if _, err := queries.CreateFunnelRoute(t.Context(), sqlcgen.CreateFunnelRouteParams{
			ID:             xid.New().String(),
			OrganizationID: org.ID,
			Label:          label,
			TargetNodeID:   "1",
			TargetPort:     8080,
			CreatedBy:      sql.NullString{String: user.ID, Valid: true},
		}); err != nil {
			t.Fatalf("CreateFunnelRoute(%q): %v", label, err)
		}
	}

	req := withPathValue(withHeadscaleClient(withTestUser(httptest.NewRequest(http.MethodDelete, "/api/machines/2", nil), user), client), "id", "2")
	rec := httptest.NewRecorder()
	h.DeleteMachine(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if deletedNodeID != "2" {
		t.Errorf("expected node 2 to be deleted upstream, got %q", deletedNodeID)
	}

	remaining, err := queries.ListFunnelRoutesByOrg(t.Context(), org.ID)
	if err != nil {
		t.Fatalf("ListFunnelRoutesByOrg: %v", err)
	}
	if len(remaining) != 0 {
		t.Errorf("got %d funnel routes after deleting the internal funnel machine, want 0", len(remaining))
	}
}

func TestRegisterMachine(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		wantStatus int
		wantReq    string // registration key and user ID sent; only checked on 200
	}{
		{
			name:       "bare token",
			body:       `{"memberId":"{alice}","key":"abcdefghijklmnopqrstuvwx"}`,
			wantStatus: http.StatusOK,
			wantReq:    "hskey-authreq-abcdefghijklmnopqrstuvwx " + `{"userId":"1"}`,
		},
		{
			name:       "already prefixed key",
			body:       `{"memberId":"{bob}","key":"hskey-authreq-abcdefghijklmnopqrstuvwx"}`,
			wantStatus: http.StatusOK,
			wantReq:    "hskey-authreq-abcdefghijklmnopqrstuvwx " + `{"userId":"2"}`,
		},
		{
			name:       "full registration URL",
			body:       `{"memberId":"{alice}","key":"https://hs.example.test/register/abcdefghijklmnopqrstuvwx"}`,
			wantStatus: http.StatusOK,
			wantReq:    "hskey-authreq-abcdefghijklmnopqrstuvwx " + `{"userId":"1"}`,
		},
		{
			name:       "missing member",
			body:       `{"key":"abcdefghijklmnopqrstuvwx"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "missing key",
			body:       `{"memberId":"{alice}"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "unrecognized key format",
			body:       `{"memberId":"{alice}","key":"not a key!!"}`,
			wantStatus: http.StatusBadRequest,
		},
		{
			name:       "headscale error propagates as 500",
			body:       `{"memberId":"{alice}","key":"hskey-authreq-failme00000000000000000000"}`,
			wantStatus: http.StatusInternalServerError,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h, queries := newTestHandlers(t)
			user, client, requests := activeOrgUser(t, h, queries)
			// Members linked to the fake's headscale users alice (1) and bob (2).
			alice := callerWithRole(t, h, user, RoleMember, "1")
			bob := callerWithRole(t, h, user, RoleMember, "2")
			body := strings.NewReplacer("{alice}", alice.ID, "{bob}", bob.ID).Replace(tc.body)
			org, err := queries.GetOrganization(t.Context(), user.OrganizationID)
			if err != nil {
				t.Fatalf("GetOrganization: %v", err)
			}

			req := withHeadscaleClientOrg(withTestUser(httptest.NewRequest(http.MethodPost, "/api/machines/register", strings.NewReader(body)), user), client, org)
			rec := httptest.NewRecorder()
			h.RegisterMachine(rec, req)

			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantReq != "" {
				last := (*requests)[len(*requests)-1]
				key := strings.TrimSuffix(strings.TrimPrefix(last.URL.Path, v0+"/auth-requests/"), "/register")
				if got := key + " " + requestBody(t, last); got != tc.wantReq {
					t.Errorf("upstream request = %s, want %s", got, tc.wantReq)
				}
			}
		})
	}
}

func TestMissingDeviceIsNotFound(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc1", "owner@example.com", true)

	tests := []struct {
		name    string
		handler http.HandlerFunc
		body    string
	}{
		{"rename", h.RenameMachine, `{"name":"new-name"}`},
		{"routes", h.SetMachineRoutes, `{"routes":[]}`},
		{"expire", h.ExpireMachine, `{"mode":"now"}`},
		{"delete", h.DeleteMachine, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(tt.body))
			req = withPathValue(withHeadscaleClient(withTestUser(req, owner), o.client), "id", "999")
			rec := httptest.NewRecorder()
			tt.handler(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Errorf("status = %d, want 404: %s", rec.Code, rec.Body)
			}
		})
	}
}

func TestRenameMachineNameTaken(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "oidc1", "owner@example.com", true)
	o.registerMachine(t, owner, "laptop")
	node := o.registerMachine(t, owner, "phone")

	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"name":"laptop"}`))
	req = withPathValue(withHeadscaleClient(withTestUser(req, owner), o.client), "id", node.ID)
	rec := httptest.NewRecorder()
	h.RenameMachine(rec, req)

	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), "already has this name") {
		t.Errorf("response = %d %s, want 409 saying the name is taken", rec.Code, rec.Body)
	}
	got, err := o.client.GetNode(t.Context(), node.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.GivenName != "phone" {
		t.Errorf("name = %q, want phone", got.GivenName)
	}
}

func TestWithoutFunnelUser(t *testing.T) {
	users := []hscl.User{
		{ID: "1", Name: "alice"},
		{ID: "2", Name: funnelproxy.AgentHeadscaleUserName},
		{ID: "3", Name: funnelproxy.AgentHeadscaleUserName, ProviderID: "https://ownscale.test/abc"},
	}
	got := withoutFunnelUser(users)
	if len(got) != 2 || got[0].ID != "1" || got[1].ID != "3" {
		t.Errorf("withoutFunnelUser() = %+v, want users 1 and 3", got)
	}
}

func TestGetMachineByIP(t *testing.T) {
	h, org, users := newOrgTestHandlers(t, RoleOwner)
	client, _, _, _ := newFakeHeadscaleServer(t)

	tests := []struct {
		name string
		ip   string
		code int
	}{
		{"known address", "100.64.0.1", http.StatusOK},
		{"unknown address", "100.64.9.9", http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := withHeadscaleClientOrg(withTestUser(httptest.NewRequest(http.MethodGet, "/", nil), users[0]), client, org)
			req.SetPathValue("ip", tt.ip)
			rec := httptest.NewRecorder()
			h.GetMachineByIP(rec, req)
			if rec.Code != tt.code {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.code, rec.Body.String())
			}
			if tt.code != http.StatusOK {
				return
			}
			var resp struct {
				Machine    struct{ ID string } `json:"machine"`
				DeviceInfo hscl.DeviceInfo     `json:"deviceInfo"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
				t.Fatal(err)
			}
			if resp.Machine.ID != "1" || resp.DeviceInfo.OS != "linux" || resp.DeviceInfo.ClientVersion != "1.80.0" {
				t.Errorf("response = %+v", resp)
			}
		})
	}
}
