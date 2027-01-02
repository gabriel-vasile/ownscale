package orgs

import (
	"strings"
	"testing"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

func TestRenderPolicy(t *testing.T) {
	groups := map[string][]string{
		"group:eng@acme.com":    {"ana@", "bob@"},
		"group:a b@acme.com":    {"ana@"},
		"group:unused@acme.com": {"bob@"},
	}
	tests := []struct {
		name, source, want string
	}{
		{"no groups", "{ // hi\n}", "{ // hi\n}"},
		{"own groups", `{"groups": {"group:eng": []}, "acls": [{"src": ["group:eng"]}]}`, `{"groups": {"group:eng": []}, "acls": [{"src": ["group:eng"]}]}`},
		{"source", `{"src": ["group:eng@acme.com"]}`, `{"src": ["group:eng@acme.com"],"groups":{"group:eng@acme.com":["ana@","bob@"]}}`},
		{"destination with ports", `{"dst": ["group:a b@acme.com:22,80-90"]}`, `{"dst": ["group:a b@acme.com:22,80-90"],"groups":{"group:a b@acme.com":["ana@"]}}`},
		{"object name", `{"x": {"group:eng@acme.com": 1}}`, `{"x": {"group:eng@acme.com": 1},"groups":{"group:eng@acme.com":["ana@","bob@"]}}`},
		{"spelled in another case", `{"src": ["group:Eng@acme.com"]}`, `{"src": ["group:Eng@acme.com"],"groups":{"group:Eng@acme.com":["ana@","bob@"]}}`},
		{"unknown group", `{"src": ["group:hr@acme.com"]}`, `{"src": ["group:hr@acme.com"],"groups":{"group:hr@acme.com":[]}}`},
		{"existing section", `{"Groups": {"group:x": []}, "src": ["group:eng@acme.com"]}`, `{"Groups": {"group:x": [],"group:eng@acme.com":["ana@","bob@"]}, "src": ["group:eng@acme.com"]}`},
		{"trailing comma and comment", "{\"src\": [\"group:hr@acme.com\"], // hr\n}", "{\"src\": [\"group:hr@acme.com\"],\"groups\":{\"group:hr@acme.com\":[]} // hr\n}"},
		{"user", `{"src": ["ana@acme.com"]}`, `{"src": ["ana@acme.com"]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := parsePolicy(tt.source)
			if err != nil {
				t.Fatal(err)
			}
			got := p.render(groups)
			if strings.Join(strings.Fields(got), "") != strings.Join(strings.Fields(tt.want), "") {
				t.Errorf("render = %s\nwant %s", got, tt.want)
			}
			if _, err := parsePolicy(got); err != nil {
				t.Errorf("the result doesn't parse: %v", err)
			}
		})
	}
}

func TestRemovePolicyTests(t *testing.T) {
	p, err := parsePolicy(`{"acls": [], "tests": [{"src": "group:a@acme.com"}], "SSH_tests": []}`)
	if err != nil {
		t.Fatal(err)
	}
	if !p.removeTests() {
		t.Error("removeTests = false, want true")
	}
	if got := p.render(nil); strings.ReplaceAll(got, " ", "") != `{"acls":[]}` {
		t.Errorf("policy without tests = %s", got)
	}
}

// TestTakesOverPolicy: a policy that only headscale has becomes the stored
// one, rather than being replaced with the default.
func TestTakesOverPolicy(t *testing.T) {
	const policy = `{"acls": [] /* mine */}`
	svc := newRealService(t)
	createStarted(t, svc, "acme")
	inst, _ := svc.running(idOf(t, svc, "acme"))
	if err := inst.client.SetPolicy(t.Context(), policy); err != nil {
		t.Fatalf("SetPolicy: %v", err)
	}
	other, err := svc.queries.CreateOrganization(t.Context(), sqlcgen.CreateOrganizationParams{ID: "other", Subdomain: "other"})
	if err != nil {
		t.Fatal(err)
	}

	if err := svc.launchPolicy(t.Context(), inst.app, other.ID); err != nil {
		t.Fatalf("launchPolicy: %v", err)
	}
	if got, err := svc.Policy(t.Context(), other.ID); err != nil || got != policy {
		t.Errorf("stored policy = %q, %v, want %q", got, err, policy)
	}
	if got, err := inst.client.GetPolicy(t.Context()); err != nil || got != policy {
		t.Errorf("policy in force = %q, %v, want %q", got, err, policy)
	}
}

func TestSyncPolicyAfterRename(t *testing.T) {
	const policy = `{"acls": [] /* the renamed one's */}`
	svc := newRealService(t)
	// stale is the organization as a request from before the rename has it.
	stale := createStarted(t, svc, "acme")
	if err := svc.ForOrg(stale).Rename(t.Context(), "bravo"); err != nil {
		t.Fatal(err)
	}
	createStarted(t, svc, "acme")
	if err := svc.savePolicy(t.Context(), stale.ID, policy); err != nil {
		t.Fatal(err)
	}

	svc.SyncPolicy(t.Context(), stale)

	tests := []struct {
		name, subdomain string
		want            bool
	}{
		{"renamed organization gets its policy", "bravo", true},
		{"new organization on the old name does not", "acme", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			inst, ok := svc.running(idOf(t, svc, tt.subdomain))
			if !ok {
				t.Fatal("not running")
			}
			got, err := inst.client.GetPolicy(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if (got == policy) != tt.want {
				t.Errorf("has the renamed organization's policy = %v, want %v", got == policy, tt.want)
			}
		})
	}
}
