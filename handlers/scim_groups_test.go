package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/tailscale/hujson"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/orgs"
)

const (
	groupPrefix = `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],`
	// engPolicy lets eng reach everything.
	engPolicy = `{"acls":[{"action":"accept","src":["group:eng@acme.com"],"dst":["*:*"]}]}`
)

func scimMembersJSON(ids ...string) string {
	members := []map[string]string{}
	for _, id := range ids {
		members = append(members, map[string]string{"value": id})
	}
	b, _ := json.Marshal(members)
	return string(b)
}

// createSCIMGroup reports the group name with members, and returns its ID.
func createSCIMGroup(t *testing.T, h *Handlers, token, name string, members ...string) string {
	t.Helper()
	body := groupPrefix + `"displayName":` + jsonQuote(name) + `,"externalId":"ext-` + name + `","members":` + scimMembersJSON(members...) + `}`
	return mustCallSCIM(t, h, token, http.MethodPost, "/Groups", body, http.StatusCreated).ID
}

// groupInForce returns the members of eng that o's headscale enforces, as
// ownscale's user IDs. It fails if the policy in force doesn't define eng.
func (o realOrg) groupInForce(t *testing.T, h *Handlers, users ...sqlcgen.User) []string {
	t.Helper()
	b, err := hujson.Standardize([]byte(o.inForce(t)))
	if err != nil {
		t.Fatal(err)
	}
	var policy struct {
		Groups map[string][]string `json:"groups"`
	}
	if err := json.Unmarshal(b, &policy); err != nil {
		t.Fatal(err)
	}
	members, ok := policy.Groups["group:eng@acme.com"]
	if !ok {
		t.Fatalf("group:eng@acme.com isn't defined in %s", b)
	}
	ids := []string{}
	for _, u := range users {
		if slices.Contains(members, h.orgs.Identifier(u.ID)+"@") {
			ids = append(ids, u.ID)
		}
	}
	if len(ids) != len(members) {
		t.Errorf("group:eng@acme.com has members %v, of which only %v are known", members, ids)
	}
	return ids
}

// scimGroupMembers returns the members the directory reads back.
func scimGroupMembers(t *testing.T, h *Handlers, token, id string) []string {
	t.Helper()
	ids := []string{}
	for _, m := range mustCallSCIM(t, h, token, http.MethodGet, "/Groups/"+id, "", http.StatusOK).Members {
		ids = append(ids, m.Value)
	}
	return ids
}

// TestSCIMGroupChanges: what identity providers send changes the group for the
// directory and in the policy in force.
func TestSCIMGroupChanges(t *testing.T) {
	h, o, owner, token := newSCIMTestHandlers(t)
	ana := getUser(t, h, createSCIMUser(t, h, token, "id-ana", "ana").ID)
	bob := getUser(t, h, createSCIMUser(t, h, token, "id-bob", "bob").ID)
	id := createSCIMGroup(t, h, token, "Eng", ana.ID)
	o.mustSavePolicy(t, h, owner, engPolicy)

	patch := func(operations string) (string, string, int) {
		return http.MethodPatch, patchPrefix + operations + `]}`, http.StatusNoContent
	}
	put := func(body string) (string, string, int) {
		return http.MethodPut, groupPrefix + body + `}`, http.StatusOK
	}
	tests := []struct {
		name string
		do   func() (method, body string, status int)
		want []string
	}{
		{"okta adds", func() (string, string, int) {
			return patch(`{"op":"add","path":"members","value":[{"value":"` + bob.ID + `","display":"bob@acme.com"}]}`)
		}, []string{ana.ID, bob.ID}},
		{"okta removes", func() (string, string, int) {
			return patch(`{"op":"remove","path":"members[value eq \"` + bob.ID + `\"]"}`)
		}, []string{ana.ID}},
		{"okta replaces", func() (string, string, int) {
			return patch(`{"op":"replace","path":"members","value":[{"value":"` + bob.ID + `","display":"bob@acme.com"}]}`)
		}, []string{bob.ID}},
		{"entra adds", func() (string, string, int) {
			return patch(`{"op":"Add","path":"members","value":[{"value":"` + ana.ID + `"}]}`)
		}, []string{ana.ID, bob.ID}},
		{"entra adds again", func() (string, string, int) {
			return patch(`{"op":"Add","path":"members","value":[{"value":"` + ana.ID + `"}]}`)
		}, []string{ana.ID, bob.ID}},
		{"entra removes", func() (string, string, int) {
			return patch(`{"op":"Remove","path":"members","value":[{"value":"` + ana.ID + `"}]}`)
		}, []string{bob.ID}},
		{"swap in one request", func() (string, string, int) {
			return patch(`{"op":"remove","path":"members[value eq \"` + bob.ID + `\"]"},{"op":"add","path":"members","value":[{"value":"` + ana.ID + `"}]}`)
		}, []string{ana.ID}},
		{"remove nobody", func() (string, string, int) {
			return patch(`{"op":"remove","path":"members","value":[]}`)
		}, []string{ana.ID}},
		{"unknown members are skipped", func() (string, string, int) {
			return patch(`{"op":"add","path":"members","value":[{"value":"nobody"},{"value":"` + owner.ID + `"}]}`)
		}, []string{ana.ID}},
		{"unknown attributes are skipped", func() (string, string, int) {
			return patch(`{"op":"replace","value":{"id":"x","displayName":"ENG","description":"all"}}`)
		}, []string{ana.ID}},
		{"only unknown attributes", func() (string, string, int) {
			return patch(`{"op":"replace","path":"description","value":"all"}`)
		}, []string{ana.ID}},
		{"clear", func() (string, string, int) { return patch(`{"op":"remove","path":"members"}`) }, []string{}},
		{"put", func() (string, string, int) {
			return put(`"displayName":"Eng","members":` + scimMembersJSON(ana.ID, bob.ID))
		}, []string{ana.ID, bob.ID}},
		{"put without members", func() (string, string, int) { return put(`"displayName":"Eng"`) }, []string{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			method, body, status := tt.do()
			mustCallSCIM(t, h, token, method, "/Groups/"+id, body, status)
			if got := scimGroupMembers(t, h, token, id); !slices.Equal(got, tt.want) {
				t.Errorf("the directory reads back %v, want %v", got, tt.want)
			}
			if got := o.groupInForce(t, h, ana, bob); !slices.Equal(got, tt.want) {
				t.Errorf("members in the policy in force = %v, want %v", got, tt.want)
			}
		})
	}

	const reAdd = `"displayName":"Eng","members":`
	t.Run("rename", func(t *testing.T) {
		mustCallSCIM(t, h, token, http.MethodPut, "/Groups/"+id, groupPrefix+reAdd+scimMembersJSON(ana.ID)+`}`, http.StatusOK)
		mustCallSCIM(t, h, token, http.MethodPatch, "/Groups/"+id, patchPrefix+`{"op":"replace","value":{"id":"`+id+`","displayName":"Ops"}}]}`, http.StatusNoContent)
		if got := o.groupInForce(t, h, ana, bob); len(got) != 0 {
			t.Errorf("the old name still has members: %v", got)
		}
		if w := o.getPolicy(t, h, owner).Warnings; len(w) != 1 || !strings.Contains(w[0], "group:eng@acme.com") {
			t.Errorf("warnings = %q, want one about group:eng@acme.com", w)
		}
		mustCallSCIM(t, h, token, http.MethodPatch, "/Groups/"+id, patchPrefix+`{"op":"replace","path":"displayName","value":"eng"}]}`, http.StatusNoContent)
		if got := o.groupInForce(t, h, ana, bob); !slices.Equal(got, []string{ana.ID}) {
			t.Errorf("members after renaming back = %v, want ana", got)
		}
	})
	t.Run("delete", func(t *testing.T) {
		mustCallSCIM(t, h, token, http.MethodDelete, "/Groups/"+id, "", http.StatusNoContent)
		if got := o.groupInForce(t, h, ana, bob); len(got) != 0 {
			t.Errorf("the deleted group still has members: %v", got)
		}
		mustCallSCIM(t, h, token, http.MethodGet, "/Groups/"+id, "", http.StatusNotFound)
		mustCallSCIM(t, h, token, http.MethodDelete, "/Groups/"+id, "", http.StatusNotFound)
	})
}

func TestSCIMGroupErrors(t *testing.T) {
	h, _, _, token := newSCIMTestHandlers(t)
	eng := createSCIMGroup(t, h, token, "Eng")
	createSCIMGroup(t, h, token, "Ops")

	tests := []struct {
		name, method, path, body string
		want                     int
	}{
		{"duplicate", http.MethodPost, "/Groups", groupPrefix + `"displayName":" eng "}`, http.StatusConflict},
		{"empty name", http.MethodPost, "/Groups", groupPrefix + `"displayName":" "}`, http.StatusBadRequest},
		{"name with @", http.MethodPost, "/Groups", groupPrefix + `"displayName":"a@b"}`, http.StatusBadRequest},
		{"rename to a duplicate", http.MethodPatch, "/Groups/" + eng, patchPrefix + `{"op":"replace","path":"displayName","value":"OPS"}]}`, http.StatusConflict},
		{"replace with a duplicate", http.MethodPut, "/Groups/" + eng, groupPrefix + `"displayName":"ops"}`, http.StatusConflict},
		{"remove nothing in particular", http.MethodPatch, "/Groups/" + eng, patchPrefix + `{"op":"remove"}]}`, http.StatusBadRequest},
		{"unknown group", http.MethodPatch, "/Groups/none", patchPrefix + `{"op":"remove","path":"members"}]}`, http.StatusNotFound},
		{"unsupported filter", http.MethodGet, "/Groups?filter=displayName+sw+%22e%22", "", http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mustCallSCIM(t, h, token, tt.method, tt.path, tt.body, tt.want)
		})
	}
	if got := mustCallSCIM(t, h, token, http.MethodGet, "/Groups/"+eng, "", http.StatusOK).DisplayName; got != "Eng" {
		t.Errorf("displayName = %q, want Eng", got)
	}
}

func TestSCIMGroupList(t *testing.T) {
	h, _, _, token := newSCIMTestHandlers(t)
	ana := createSCIMUser(t, h, token, "id-ana", "ana").ID
	eng := createSCIMGroup(t, h, token, "Eng", ana)
	ops := createSCIMGroup(t, h, token, "Ops", ana)

	tests := []struct {
		name, query string
		want        []string
		wantMembers bool
	}{
		{"all", "", []string{eng, ops}, true},
		{"page", "?startIndex=2&count=1", []string{ops}, true},
		{"by name", "?filter=displayName+eq+%22eNG%22", []string{eng}, true},
		{"by externalId", "?filter=externalId+eq+%22ext-Ops%22", []string{ops}, true},
		{"by id", "?filter=id+eq+%22" + eng + "%22", []string{eng}, true},
		{"none", "?filter=displayName+eq+%22hr%22", nil, false},
		{"entra leaves members out", "?excludedAttributes=members&filter=displayName+eq+%22eng%22", []string{eng}, false},
		{"only some attributes", "?attributes=id,displayName", []string{eng, ops}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := mustCallSCIM(t, h, token, http.MethodGet, "/Groups"+tt.query, "", http.StatusOK)
			var got []string
			for _, g := range res.Resources {
				got = append(got, g.ID)
				if (len(g.Members) > 0) != tt.wantMembers {
					t.Errorf("group %s has members %v, want any: %v", g.ID, g.Members, tt.wantMembers)
				}
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("groups = %v, want %v", got, tt.want)
			}
		})
	}
}

// TestSCIMGroupsStayInOrganization: a directory neither sees nor changes the
// groups and people of another organization.
func TestSCIMGroupsStayInOrganization(t *testing.T) {
	h, _, _, token := newSCIMTestHandlers(t)
	ana := createSCIMUser(t, h, token, "id-ana", "ana").ID
	eng := createSCIMGroup(t, h, token, "eng", ana)

	other := insertOrg(t, h.queries, "other")
	const otherToken = "other-token"
	if err := h.queries.SetDirectoryToken(t.Context(), sqlcgen.SetDirectoryTokenParams{
		OrganizationID: other.ID, Provider: "oidc1", TokenHash: hashDirectoryToken(otherToken), Domain: "other.com",
	}); err != nil {
		t.Fatalf("SetDirectoryToken: %v", err)
	}
	if res := mustCallSCIM(t, h, otherToken, http.MethodGet, "/Groups", "", http.StatusOK); len(res.Resources) != 0 {
		t.Errorf("another organization's directory lists %v", res.Resources)
	}
	mustCallSCIM(t, h, otherToken, http.MethodGet, "/Groups/"+eng, "", http.StatusNotFound)
	mustCallSCIM(t, h, otherToken, http.MethodDelete, "/Groups/"+eng, "", http.StatusNotFound)
	mustCallSCIM(t, h, otherToken, http.MethodPut, "/Groups/"+eng, groupPrefix+`"displayName":"x"}`, http.StatusNotFound)
	mine := createSCIMGroup(t, h, otherToken, "eng", ana)
	if got := scimGroupMembers(t, h, otherToken, mine); len(got) != 0 {
		t.Errorf("another organization's member was added: %v", got)
	}
}

// TestPolicyFollowsMembers: people who can't use the organization are out of
// their groups in the policy in force, and get back in when they can.
func TestPolicyFollowsMembers(t *testing.T) {
	h, o, owner, token := newSCIMTestHandlers(t)
	ana := o.createEmployee(t, h, RoleMember, "oidc1", "id-ana")
	createSCIMUser(t, h, token, "id-ana", "ana")
	id := createSCIMGroup(t, h, token, "eng", ana.ID)
	o.mustSavePolicy(t, h, owner, engPolicy)
	setActive := func(active string) func() {
		return func() {
			mustCallSCIM(t, h, token, http.MethodPatch, "/Users/"+ana.ID, patchPrefix+`{"op":"replace","value":{"active":`+active+`}}]}`, http.StatusOK)
		}
	}

	steps := []struct {
		name string
		do   func()
		want bool
	}{
		{"policy saved", func() {}, true},
		{"the directory deactivates them", setActive("false"), false},
		{"the directory reactivates them", setActive("true"), true},
		{"an admin suspends them", func() { mustSetSuspended(t, h, owner, ana, true) }, false},
		{"an admin restores them", func() { mustSetSuspended(t, h, owner, ana, false) }, true},
	}
	for _, s := range steps {
		s.do()
		if got := len(o.groupInForce(t, h, ana)) == 1; got != s.want {
			t.Errorf("%s: in the group = %v, want %v", s.name, got, s.want)
		}
	}

	// Members who left aren't put back by an admin restoring them.
	mustCallSCIM(t, h, token, http.MethodDelete, "/Users/"+ana.ID, "", http.StatusNoContent)
	mustSetSuspended(t, h, owner, ana, false)
	if got := o.groupInForce(t, h, ana); len(got) != 0 {
		t.Errorf("still in the group after the directory deleted them: %v", got)
	}
	if got := scimGroupMembers(t, h, token, id); len(got) != 0 {
		t.Errorf("the directory still reads back %v", got)
	}
}

// TestPolicyTestsDontKeepMembers: a removal applies even if the policy's own
// tests fail without the person, and the admins get a warning.
func TestPolicyTestsDontKeepMembers(t *testing.T) {
	h, o, owner, token := newSCIMTestHandlers(t)
	ana := o.createEmployee(t, h, RoleMember, "oidc1", "id-ana")
	createSCIMUser(t, h, token, "id-ana", "ana")
	node := o.registerMachine(t, ana, "laptop")
	ip := node.IPAddresses[0]
	id := createSCIMGroup(t, h, token, "eng", ana.ID)
	o.mustSavePolicy(t, h, owner, strings.TrimSuffix(engPolicy, "}")+`,"tests":[{"src":"`+ip+`","accept":["`+ip+`:22"]}]}`)
	if w := o.getPolicy(t, h, owner).Warnings; len(w) != 0 {
		t.Fatalf("warnings = %q, want none", w)
	}

	mustCallSCIM(t, h, token, http.MethodPatch, "/Groups/"+id, patchPrefix+`{"op":"remove","path":"members"}]}`, http.StatusNoContent)
	if got := o.groupInForce(t, h, ana); len(got) != 0 {
		t.Errorf("still in the group: %v", got)
	}
	if w := o.getPolicy(t, h, owner).Warnings; len(w) != 1 || !strings.Contains(w[0], "want accept, got deny") {
		t.Errorf("warnings = %q, want one about the failing test", w)
	}
}

// TestDisconnectedDirectoryLosesGroups: without its directory the
// organization has no groups, and the policy using them stays valid.
func TestDisconnectedDirectoryLosesGroups(t *testing.T) {
	h, o, owner, token := newSCIMTestHandlers(t)
	ana := getUser(t, h, createSCIMUser(t, h, token, "id-ana", "ana").ID)
	createSCIMGroup(t, h, token, "Eng", ana.ID)
	o.mustSavePolicy(t, h, owner, engPolicy)
	want := []directoryGroup{{Name: "group:eng@acme.com", Members: 1}}
	if got := getDirectory(t, h, owner).Groups; !slices.Equal(got, want) {
		t.Fatalf("groups = %v, want %v", got, want)
	}

	rec := httptest.NewRecorder()
	h.DeleteDirectory(rec, withTestUser(httptest.NewRequest(http.MethodDelete, "/api/directory", nil), owner))
	if rec.Code != http.StatusOK {
		t.Fatalf("DeleteDirectory: status = %d: %s", rec.Code, rec.Body)
	}
	if got := o.groupInForce(t, h, ana); len(got) != 0 {
		t.Errorf("still in the group: %v", got)
	}
	connectDirectory(t, h, owner)
	if got := getDirectory(t, h, owner).Groups; len(got) != 0 {
		t.Errorf("groups after connecting again = %v, want none", got)
	}
}

// TestGroupsWhileAsleep: a sleeping organization isn't woken by its directory,
// and has the current groups once it wakes up.
func TestGroupsWhileAsleep(t *testing.T) {
	h, o, owner, token := newSCIMTestHandlers(t)
	ana := getUser(t, h, createSCIMUser(t, h, token, "id-ana", "ana").ID)
	id := createSCIMGroup(t, h, token, "eng")
	o.mustSavePolicy(t, h, owner, engPolicy)
	if err := h.orgs.ForOrg(o.org).Sleep(t.Context()); err != nil {
		t.Fatalf("Sleep: %v", err)
	}

	mustCallSCIM(t, h, token, http.MethodPatch, "/Groups/"+id, patchPrefix+`{"op":"add","path":"members","value":`+scimMembersJSON(ana.ID)+`}]}`, http.StatusNoContent)
	if got := h.orgs.Status(o.org.Subdomain); got != orgs.StatusSleeping {
		t.Errorf("status = %v, want it asleep", got)
	}
	client, err := h.orgs.Ensure(t.Context(), o.org.Subdomain)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	o.client = client
	if got := o.groupInForce(t, h, ana); !slices.Equal(got, []string{ana.ID}) {
		t.Errorf("members once awake = %v, want ana", got)
	}
}
