package handlers

import (
	"net/http"
	"testing"

	"github.com/tailscale/hujson"
)

func TestGetAuthRestrictionsDefaultsToEmpty(t *testing.T) {
	h, _, users := newOrgTestHandlers(t, RoleMember)

	out, err := h.getAuthRestrictions(userContext(t, users[0]), &struct{}{})
	if err != nil {
		t.Fatalf("getAuthRestrictions: %v", err)
	}
	if out.Body.CanManage {
		t.Error("canManage = true for a plain member, want false")
	}
	if _, err := hujson.Parse([]byte(out.Body.Content)); err != nil {
		t.Errorf("default content isn't HuJSON: %v", err)
	}
}

func TestUpdateAuthRestrictions(t *testing.T) {
	valid := `{"domains":["example.com"],"groups":["group:eng"],"users":["alice@example.com"]}`
	tests := []struct {
		name       string
		role       string
		content    string
		wantStatus int
	}{
		{"member", RoleMember, valid, http.StatusForbidden},
		{"invalid HuJSON", RoleOwner, `not valid hujson {{{`, http.StatusBadRequest},
		{"owner", RoleOwner, valid, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _, users := newOrgTestHandlers(t, tt.role)
			ctx := userContext(t, users[0])

			_, err := h.updateAuthRestrictions(ctx, hujsonIn(tt.content))
			if got := statusOf(t, err); got != tt.wantStatus {
				t.Fatalf("status = %d, want %d (%v)", got, tt.wantStatus, err)
			}
			if tt.wantStatus != http.StatusOK {
				return
			}
			out, err := h.getAuthRestrictions(ctx, &struct{}{})
			if err != nil {
				t.Fatalf("getAuthRestrictions: %v", err)
			}
			if out.Body.Content != tt.content {
				t.Errorf("content = %q, want %q", out.Body.Content, tt.content)
			}
			if !out.Body.CanManage {
				t.Error("canManage = false for an owner, want true")
			}
		})
	}
}
