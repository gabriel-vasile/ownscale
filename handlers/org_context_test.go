package handlers

import (
	"net/http"
	"testing"

	"github.com/gabriel-vasile/ownscale/orgs"
)

// TestEnsureHeadscale checks that operations get the organization's client,
// and that headscale that can't run answers 503.
func TestEnsureHeadscale(t *testing.T) {
	tests := []struct {
		name       string
		err        error
		wantStatus int
	}{
		{"running", nil, http.StatusOK},
		{"not running", orgs.ErrNotRunning, http.StatusServiceUnavailable},
		{"database missing", orgs.ErrDatabaseMissing, http.StatusServiceUnavailable},
		{"too many organizations", orgs.ErrClientLimit, http.StatusTooManyRequests},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, queries := newTestHandlers(t)
			user, client, _ := activeOrgUser(t, h, queries)
			if tt.err != nil {
				h.hs = fakeHeadscaleClients{err: tt.err}
			}

			ctx, err := h.ensureHeadscale(userContext(t, user))
			if got := statusOf(t, err); got != tt.wantStatus {
				t.Fatalf("status = %d, want %d (%v)", got, tt.wantStatus, err)
			}
			gotClient, org := headscaleFromContext(ctx)
			if tt.err == nil && (gotClient != client || org.ID != user.OrganizationID) {
				t.Errorf("context has client %p of org %q, want the organization's %p of %q", gotClient, org.ID, client, user.OrganizationID)
			}
			if tt.err != nil && gotClient != nil {
				t.Error("context has a client without a running headscale")
			}
		})
	}
}
