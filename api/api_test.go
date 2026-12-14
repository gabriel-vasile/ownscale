package api_test

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gabriel-vasile/ownscale/api"
	"github.com/gabriel-vasile/ownscale/api/client"
	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/handlers"
	"github.com/gabriel-vasile/ownscale/server"
)

func TestSpecIsCommitted(t *testing.T) {
	want, err := api.Spec()
	if err != nil {
		t.Fatalf("Spec: %v", err)
	}
	got, err := os.ReadFile("openapi.yaml")
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Error("api/openapi.yaml is stale: run `make api`")
	}
}

// TestClient drives the console API through the generated client, over
// the mux cmd/ownscale serves.
func TestClient(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	_, queries := dbtest.New(t)
	h, err := handlers.New(queries, &config.Config{DataDir: t.TempDir()}, nil, logger, nil)
	if err != nil {
		t.Fatalf("handlers.New: %v", err)
	}
	requireAuth := func(next http.HandlerFunc) http.HandlerFunc {
		return auth.RequireAuthAPI(queries.Queries, next)
	}
	ts := httptest.NewServer(server.NewMux(h, requireAuth, logger, http.NotFoundHandler(), nil))
	t.Cleanup(ts.Close)

	auth.Setup("test-session-secret-at-least-32-bytes-long")
	org := dbtest.CreateOrg(t, queries.Queries, "acme")
	member := dbtest.CreateUser(t, queries.Queries, org.ID, handlers.RoleMember)
	rec := httptest.NewRecorder()
	if err := auth.StoreUserSession(rec, httptest.NewRequest(http.MethodGet, "/", nil), member.ID); err != nil {
		t.Fatalf("StoreUserSession: %v", err)
	}
	signedIn := client.WithRequestEditorFn(func(_ context.Context, req *http.Request) error {
		for _, c := range rec.Result().Cookies() {
			req.AddCookie(c)
		}
		return nil
	})
	anonymous, err := client.NewClientWithResponses(ts.URL)
	if err != nil {
		t.Fatalf("NewClientWithResponses: %v", err)
	}
	c, err := client.NewClientWithResponses(ts.URL, signedIn)
	if err != nil {
		t.Fatalf("NewClientWithResponses: %v", err)
	}

	tests := []struct {
		name       string
		call       func() (status int, errBody *client.ErrorModel, err error)
		wantStatus int
		wantError  string
	}{
		{
			name: "signed out",
			call: func() (int, *client.ErrorModel, error) {
				r, err := anonymous.GetDNSSettingsWithResponse(t.Context())
				if err != nil {
					return 0, nil, err
				}
				return r.StatusCode(), r.JSON401, nil
			},
			wantStatus: http.StatusUnauthorized,
			wantError:  "unauthenticated",
		},
		{
			name: "invalid body",
			call: func() (int, *client.ErrorModel, error) {
				r, err := c.UpdateDERPSettingsWithBodyWithResponse(t.Context(), "application/json", strings.NewReader(`{"tailscale":"yes"}`))
				if err != nil {
					return 0, nil, err
				}
				return r.StatusCode(), r.JSON422, nil
			},
			wantStatus: http.StatusUnprocessableEntity,
			wantError:  "validation failed",
		},
		{
			name: "forbidden",
			call: func() (int, *client.ErrorModel, error) {
				r, err := c.UpdateDERPSettingsWithResponse(t.Context(), client.DERPSettings{Ownscale: true, Servers: []client.DERPServer{}})
				if err != nil {
					return 0, nil, err
				}
				return r.StatusCode(), r.JSON403, nil
			},
			wantStatus: http.StatusForbidden,
			wantError:  "only owners and admins can edit DERP settings",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, body, err := tt.call()
			if err != nil {
				t.Fatal(err)
			}
			if status != tt.wantStatus {
				t.Fatalf("status = %d, want %d", status, tt.wantStatus)
			}
			if body == nil || !strings.HasPrefix(body.Error, tt.wantError) {
				t.Errorf("error body = %+v, want one starting with %q", body, tt.wantError)
			}
		})
	}
}
