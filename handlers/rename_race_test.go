package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// renamingClients runs rename once a request has its client, as a rename by
// someone else at that moment would.
type renamingClients struct {
	headscaleClients
	rename func()
}

func (c *renamingClients) Ensure(ctx context.Context, orgID string) (*hscl.Client, error) {
	client, err := c.headscaleClients.Ensure(ctx, orgID)
	c.rename()
	return client, err
}

func (c *renamingClients) WithClient(ctx context.Context, orgID string, f func(*hscl.Client) error) error {
	// The rename waits for f, so it can't run on the same goroutine.
	var wg sync.WaitGroup
	defer wg.Wait()
	return c.headscaleClients.WithClient(ctx, orgID, func(client *hscl.Client) error {
		wg.Go(c.rename)
		return f(client)
	})
}

// TestRenameDuringRequest: a request whose organization is renamed meanwhile
// changes nothing in the organization that took the old subdomain.
func TestRenameDuringRequest(t *testing.T) {
	tests := []struct {
		name string
		do   func(t *testing.T, h *Handlers, org sqlcgen.Organization, member sqlcgen.User)
	}{
		{"create auth key", func(t *testing.T, h *Handlers, _ sqlcgen.Organization, member sqlcgen.User) {
			body := `{"memberId":"` + member.ID + `","expiryDays":1}`
			req := withTestUser(httptest.NewRequest(http.MethodPost, "/api/auth-keys", strings.NewReader(body)), member)
			h.RequireHeadscaleClient(h.CreateAuthKey)(httptest.NewRecorder(), req)
		}},
		{"join", func(t *testing.T, h *Handlers, org sqlcgen.Organization, _ sqlcgen.User) {
			if _, err := h.createJoiningUser(t.Context(), sqlcgen.CreateUserParams{
				ID: "joiner", Provider: "oidc1", ProviderUserID: "joiner", Email: "joiner@corp.com", EmailVerified: 1,
			}, sqlcgen.OrgJoinRule{OrganizationID: org.ID, Role: RoleMember}); err != nil {
				t.Errorf("createJoiningUser: %v", err)
			}
		}},
		{"delete unused user", func(t *testing.T, h *Handlers, _ sqlcgen.Organization, member sqlcgen.User) {
			h.deleteUnusedHeadscaleUser(t.Context(), member)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, o := newRealOrgTestHandlers(t)
			member := o.createMember(t, h, RoleMember, "oidc1", "member@corp.com", true)
			var other sqlcgen.Organization
			h.hs = &renamingClients{headscaleClients: h.hs, rename: func() {
				if err := h.orgs.ForOrg(o.org).Rename(t.Context(), "bravo"); err != nil {
					t.Errorf("Rename: %v", err)
					return
				}
				var err error
				if other, err = h.orgs.Create(t.Context(), "acme"); err != nil {
					t.Errorf("Create: %v", err)
					return
				}
				client, err := h.orgs.Ensure(t.Context(), other.ID)
				if err != nil {
					t.Errorf("Ensure: %v", err)
					return
				}
				// Each headscale numbers its users from 1, so IDs repeat between them.
				user, err := client.CreateUser(t.Context(), hscl.CreateUserParams{Name: "other"})
				if err != nil || user.ID != member.HeadscaleUserID {
					t.Errorf("CreateUser = %+v, %v, want ID %s", user, err, member.HeadscaleUserID)
				}
			}}

			tt.do(t, h, o.org, member)

			client, err := h.orgs.Ensure(t.Context(), other.ID)
			if err != nil {
				t.Fatalf("Ensure: %v", err)
			}
			users, err := client.ListUsers(t.Context())
			if err != nil {
				t.Fatalf("ListUsers: %v", err)
			}
			var names []string
			for _, u := range users {
				names = append(names, u.Name)
			}
			if !slices.Equal(names, []string{"other"}) {
				t.Errorf("the other organization's users = %v, want [other]", names)
			}
			keys, err := client.ListPreAuthKeys(t.Context())
			if err != nil {
				t.Fatalf("ListPreAuthKeys: %v", err)
			}
			if len(keys) != 0 {
				t.Errorf("the other organization got %d auth keys, want 0", len(keys))
			}
		})
	}
}
