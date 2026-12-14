package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	clientv0 "github.com/juanfont/headscale/gen/client/headscale/v0"

	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/hscl/hstest"
)

// failingPolicy makes the fake headscale reject a policy, as it does for a
// failing "tests" entry.
const failingPolicy = `{"tests":[{"src":"alice@","deny":["10.0.0.2:22"]}]}`

// rejectPolicy writes headscale's refusal of a policy whose tests fail.
func rejectPolicy(w http.ResponseWriter) {
	hstest.Answer(w, http.StatusUnprocessableEntity, clientv0.Problem{
		Status: http.StatusUnprocessableEntity,
		Code:   clientv0.ProblemCodePolicyInvalid,
		Detail: "The policy is not valid",
		Details: map[string]any{
			"failedTests": []map[string]any{{"kind": "acl", "index": 0, "src": "alice@", "dst": "10.0.0.2:22", "want": "deny", "got": "accept"}},
		},
	})
}

// newFakePolicyServer builds a fake implementing headscale's policy
// endpoints backed by an in-memory policy string, and a *hscl.Client
// pointed at it. It rejects failingPolicy.
func newFakePolicyServer(t *testing.T, initial string) (*hscl.Client, *string) {
	t.Helper()
	policy := initial

	mux := http.NewServeMux()
	mux.HandleFunc(v0+"/policy", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut {
			var body clientv0.SetPolicyBody
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			if body.Policy == failingPolicy {
				rejectPolicy(w)
				return
			}
			if r.URL.Query().Get("dryRun") != "true" {
				policy = body.Policy
			}
		}
		hstest.Answer(w, http.StatusOK, clientv0.Policy{Mode: "database", Policy: policy})
	})
	return hscl.NewUnix(hstest.Socket(t, mux)), &policy
}

func TestGetAccessControlPolicyReturnsEmptyStringAsIs(t *testing.T) {
	h, _, users := newOrgTestHandlers(t, RoleMember)
	// orgs.Service seeds a default policy, so headscale reporting none is
	// unexpected; the operation passes it through as-is anyway.
	client, _ := newFakePolicyServer(t, "")

	out, err := h.getAccessControlPolicy(userHeadscaleContext(t, users[0], client), &struct{}{})
	if err != nil {
		t.Fatalf("getAccessControlPolicy: %v", err)
	}
	if out.Body.Content != "" {
		t.Errorf("content = %q, want empty string (no fallback)", out.Body.Content)
	}
	if out.Body.CanManage {
		t.Error("canManage = true for a plain member, want false")
	}
}

func TestUpdateAccessControlPolicyPersists(t *testing.T) {
	h, _, users := newOrgTestHandlers(t, RoleOwner)
	client, stored := newFakePolicyServer(t, "")
	ctx := userHeadscaleContext(t, users[0], client)

	newPolicy := `{"acls":[{"action":"accept","src":["tag:test"],"dst":["*:*"]}]}`
	if _, err := h.updateAccessControlPolicy(ctx, hujsonIn(newPolicy)); err != nil {
		t.Fatalf("updateAccessControlPolicy: %v", err)
	}
	if *stored != newPolicy {
		t.Fatalf("policy stored on the fake headscale server = %q, want %q", *stored, newPolicy)
	}

	out, err := h.getAccessControlPolicy(ctx, &struct{}{})
	if err != nil {
		t.Fatalf("getAccessControlPolicy: %v", err)
	}
	if out.Body.Content != newPolicy {
		t.Errorf("content = %q, want %q", out.Body.Content, newPolicy)
	}
	if !out.Body.CanManage {
		t.Error("canManage = false for an owner, want true")
	}
}

func TestAccessControlPolicyTests(t *testing.T) {
	tests := []struct {
		name       string
		role       string
		content    string
		check      bool
		wantStatus int
		wantError  string
	}{
		{"check passes", RoleOwner, `{"acls":[]}`, true, http.StatusOK, ""},
		{"check shows the failing test", RoleOwner, failingPolicy, true, http.StatusBadRequest, "alice@ -> 10.0.0.2:22: want deny, got accept"},
		{"save shows the failing test", RoleOwner, failingPolicy, false, http.StatusBadRequest, "alice@ -> 10.0.0.2:22: want deny, got accept"},
		{"check rejects invalid HuJSON", RoleOwner, `{{{`, true, http.StatusBadRequest, "invalid HuJSON"},
		{"save rejects invalid HuJSON", RoleOwner, `{{{`, false, http.StatusBadRequest, "invalid HuJSON"},
		{"check needs a manager", RoleMember, `{"acls":[]}`, true, http.StatusForbidden, ""},
		{"save needs a manager", RoleMember, `{"acls":[]}`, false, http.StatusForbidden, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _, users := newOrgTestHandlers(t, tt.role)
			client, stored := newFakePolicyServer(t, "")
			handle := h.updateAccessControlPolicy
			if tt.check {
				handle = h.checkAccessControlPolicy
			}

			_, err := handle(userHeadscaleContext(t, users[0], client), hujsonIn(tt.content))
			if got := statusOf(t, err); got != tt.wantStatus {
				t.Fatalf("status = %d, want %d (%v)", got, tt.wantStatus, err)
			}
			if err != nil && !strings.Contains(err.Error(), tt.wantError) {
				t.Errorf("error = %q, want it to contain %q", err, tt.wantError)
			}
			if tt.check && *stored != "" {
				t.Errorf("check saved the policy: %q", *stored)
			}
		})
	}
}
