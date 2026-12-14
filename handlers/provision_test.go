package handlers

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// TestSleepingOrganizationWakes checks that headscale-backed endpoints wake
// an organization whose headscale was put to sleep.
func TestSleepingOrganizationWakes(t *testing.T) {
	tests := []struct {
		name string
		path string
	}{
		{"list machines", "/api/machines"},
		{"list auth keys", "/api/auth-keys"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, queries := newTestHandlers(t)
			org, err := h.orgs.Create(t.Context(), "acme")
			if err != nil {
				t.Fatalf("Create: %v", err)
			}
			owner := dbtest.CreateUser(t, queries.Queries, org.ID, RoleOwner)
			if err := h.orgs.ForOrg(org).Sleep(t.Context()); err != nil {
				t.Fatalf("Sleep: %v", err)
			}

			req := withTestUser(httptest.NewRequest(http.MethodGet, tt.path, nil), owner)
			rec := httptest.NewRecorder()
			serveAPI(h, rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want %d: %s", rec.Code, http.StatusOK, rec.Body)
			}
			if got := h.orgs.Status(org.Subdomain); got != orgs.StatusActive {
				t.Errorf("Status = %q, want %q", got, orgs.StatusActive)
			}
		})
	}
}
