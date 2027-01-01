package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// sendPolicy has caller save content as the policy, or only check it.
func (o realOrg) sendPolicy(h *Handlers, caller sqlcgen.User, content string, check bool) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	body := strings.NewReader(`{"content":` + jsonQuote(content) + `}`)
	handler, req := h.UpdateAccessControlPolicy, httptest.NewRequest(http.MethodPut, "/api/access-control", body)
	if check {
		handler, req = h.CheckAccessControlPolicy, httptest.NewRequest(http.MethodPost, "/api/access-control/check", body)
	}
	handler(rec, withHeadscaleClientOrg(withTestUser(req, caller), o.client, o.org))
	return rec
}

func (o realOrg) mustSavePolicy(t *testing.T, h *Handlers, caller sqlcgen.User, content string) {
	t.Helper()
	if rec := o.sendPolicy(h, caller, content, false); rec.Code != http.StatusOK {
		t.Fatalf("save policy: status = %d: %s", rec.Code, rec.Body)
	}
}

type policyView struct {
	Content   string   `json:"content"`
	CanManage bool     `json:"canManage"`
	Warnings  []string `json:"warnings"`
}

func (o realOrg) getPolicy(t *testing.T, h *Handlers, caller sqlcgen.User) policyView {
	t.Helper()
	rec := httptest.NewRecorder()
	req := withTestUser(httptest.NewRequest(http.MethodGet, "/api/access-control", nil), caller)
	h.GetAccessControlPolicy(rec, withHeadscaleClientOrg(req, o.client, o.org))
	var got policyView
	if err := json.NewDecoder(rec.Body).Decode(&got); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("get policy: status = %d, %v", rec.Code, err)
	}
	return got
}

// inForce returns the policy o's headscale enforces.
func (o realOrg) inForce(t *testing.T) string {
	t.Helper()
	policy, err := o.client.GetPolicy(t.Context())
	if err != nil {
		t.Fatalf("GetPolicy: %v", err)
	}
	return policy
}

func (o realOrg) setTags(h *Handlers, caller sqlcgen.User, nodeID, tags string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/machines/"+nodeID+"/tags", strings.NewReader(`{"tags":`+tags+`}`))
	h.SetMachineTags(rec, withPathValue(withHeadscaleClientOrg(withTestUser(req, caller), o.client, o.org), "id", nodeID))
	return rec
}

func TestAccessControlPolicy(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "google", "owner@corp.com", true)
	member := o.createMember(t, h, RoleMember, "google", "member@corp.com", true)
	ip := o.registerMachine(t, member, "laptop").IPAddresses[0]
	const allowAll = `"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]`
	policyTest := func(want string) string {
		return `{` + allowAll + `,"tests":[{"src":"` + ip + `","` + want + `":["` + ip + `:22"]}]}`
	}

	tests := []struct {
		name    string
		caller  sqlcgen.User
		content string
		want    int
		reason  string
	}{
		{"passes", owner, policyTest("accept"), http.StatusOK, ""},
		{"own test fails", owner, policyTest("deny"), http.StatusBadRequest, "want deny, got accept"},
		{"invalid HuJSON", owner, `{"acls": [`, http.StatusBadRequest, "invalid HuJSON"},
		{"defines a directory group", owner, `{"groups":{"group:eng@acme.com":[]}}`, http.StatusBadRequest, "come from your company's directory"},
		{"unknown own group", owner, `{"acls":[{"action":"accept","src":["group:eng"],"dst":["*:*"]}]}`, http.StatusBadRequest, "group:eng"},
		{"not a manager", member, `{}`, http.StatusForbidden, "only owners and admins"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			before := o.getPolicy(t, h, owner).Content
			for _, check := range []bool{true, false} {
				rec := o.sendPolicy(h, tt.caller, tt.content, check)
				if rec.Code != tt.want || !strings.Contains(rec.Body.String(), tt.reason) {
					t.Errorf("check %v: status = %d %s, want %d with %q", check, rec.Code, rec.Body, tt.want, tt.reason)
				}
				want := before
				if !check && tt.want == http.StatusOK {
					want = tt.content
				}
				if got := o.getPolicy(t, h, owner).Content; got != want {
					t.Errorf("check %v: policy = %s, want %s", check, got, want)
				}
			}
		})
	}
	if got := o.getPolicy(t, h, member); got.CanManage || len(got.Warnings) != 0 {
		t.Errorf("a member gets %+v, want it read-only", got)
	}
}

func TestSetMachineTags(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "google", "owner@corp.com", true)
	admin := o.createMember(t, h, RoleAdmin, "google", "admin@corp.com", true)
	node := o.registerMachine(t, owner, "server")

	tests := []struct {
		name, tags string
		want       int
		wantTags   []string
	}{
		{"prefix is added", `["server"]`, http.StatusOK, []string{"tag:server"}},
		{"prefix is kept", `["tag:web"]`, http.StatusOK, []string{"tag:web"}},
		{"case is lowered", `["Tag:API","Cache"]`, http.StatusOK, []string{"tag:api", "tag:cache"}},
		{"duplicates and blanks are dropped", `["api","tag:api","","  "]`, http.StatusOK, []string{"tag:api"}},
		{"several with spaces", `[" db ","tag:web"]`, http.StatusOK, []string{"tag:db", "tag:web"}},
		{"empty", `[""]`, http.StatusBadRequest, []string{"tag:db", "tag:web"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if rec := o.setTags(h, admin, node.ID, tt.tags); rec.Code != tt.want {
				t.Fatalf("status = %d: %s, want %d", rec.Code, rec.Body, tt.want)
			}
			got, err := o.client.GetNode(t.Context(), node.ID)
			if err != nil {
				t.Fatal(err)
			}
			slices.Sort(got.Tags)
			if !slices.Equal(got.Tags, tt.wantTags) {
				t.Errorf("tags = %v, want %v", got.Tags, tt.wantTags)
			}
		})
	}
}

// TestSetMachineTagsKeepsPolicy: a new tag is added to the policy as its
// admins wrote it, without the directory's groups.
func TestSetMachineTagsKeepsPolicy(t *testing.T) {
	h, o, owner, token := newSCIMTestHandlers(t)
	ana := getUser(t, h, createSCIMUser(t, h, token, "id-ana", "ana").ID)
	createSCIMGroup(t, h, token, "eng", ana.ID)
	node := o.registerMachine(t, owner, "server")
	o.mustSavePolicy(t, h, owner, "// ours\n"+engPolicy)

	if rec := o.setTags(h, owner, node.ID, `["web"]`); rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	got := o.getPolicy(t, h, owner).Content
	if !strings.Contains(got, "// ours") || !strings.Contains(got, `"tag:web"`) || strings.Contains(got, `"groups"`) {
		t.Errorf("policy = %s, want the comment, the tag and no groups", got)
	}
	if members := o.groupInForce(t, h, ana); len(members) != 1 {
		t.Errorf("ana isn't in the group in force")
	}
	if rec := o.setTags(h, owner, node.ID, `["web"]`); rec.Code != http.StatusOK {
		t.Fatalf("status = %d: %s", rec.Code, rec.Body)
	}
	if again := o.getPolicy(t, h, owner).Content; again != got {
		t.Errorf("tagging again changed the policy to %s", again)
	}
}
