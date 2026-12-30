package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/markbates/goth"
	"github.com/markbates/goth/gothic"
	"github.com/zitadel/oidc/v3/pkg/oidc"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/rs/xid"
)

func TestJoinKey(t *testing.T) {
	tests := []struct {
		name string
		user goth.User
		want string
	}{
		{
			name: "google workspace",
			user: goth.User{Provider: "google", Email: "a@acme.com", RawData: map[string]any{"hd": "Acme.com", "verified_email": true}},
			want: "acme.com",
		},
		{
			name: "google consumer account with a company address",
			user: goth.User{Provider: "google", Email: "a@acme.com", RawData: map[string]any{"verified_email": true}},
		},
		{
			name: "oidc verified",
			user: goth.User{Provider: "oidc1", Email: "a@Acme.com", RawData: map[string]any{"email_verified": true}},
			want: "acme.com",
		},
		{
			name: "oidc public email domain",
			user: goth.User{Provider: "oidc1", Email: "a@Gmail.com", RawData: map[string]any{"email_verified": true}},
		},
		{
			name: "oidc disposable email domain",
			user: goth.User{Provider: "oidc1", Email: "a@mailinator.com", RawData: map[string]any{"email_verified": true}},
		},
		{
			name: "oidc unverified",
			user: goth.User{Provider: "oidc1", Email: "a@acme.com", RawData: map[string]any{"email_verified": false}},
		},
		{
			name: "oidc verified as a string",
			user: goth.User{Provider: "oidc1", Email: "a@acme.com", RawData: map[string]any{"email_verified": "true"}},
		},
		{
			name: "oidc without email",
			user: goth.User{Provider: "oidc1", RawData: map[string]any{"email_verified": true}},
		},
		{
			name: "microsoft work account",
			user: goth.User{Provider: "microsoft", RawData: map[string]any{"userPrincipalName": "a@Acme.com", "verifiedDomains": []string{"acme.onmicrosoft.com", "ACME.com"}}},
			want: "acme.com",
		},
		{
			name: "microsoft personal account with a company address",
			user: goth.User{Provider: "microsoft", Email: "a@acme.com", RawData: map[string]any{"userPrincipalName": "a@acme.com"}},
		},
		{
			name: "microsoft email at another company",
			user: goth.User{Provider: "microsoft", Email: "ceo@acme.com", RawData: map[string]any{"userPrincipalName": "a@evil.com", "verifiedDomains": []string{"evil.com"}}},
			want: "evil.com",
		},
		{
			name: "microsoft unverified domain",
			user: goth.User{Provider: "microsoft", RawData: map[string]any{"userPrincipalName": "a@acme.com", "verifiedDomains": []string{"other.com"}}},
		},
		{
			name: "microsoft guest",
			user: goth.User{Provider: "microsoft", RawData: map[string]any{"userPrincipalName": "a_gmail.com#EXT#@acme.onmicrosoft.com", "verifiedDomains": []string{"acme.onmicrosoft.com"}}},
		},
		{
			name: "microsoft without a sign-in name",
			user: goth.User{Provider: "microsoft", RawData: map[string]any{"verifiedDomains": []string{""}}},
		},
		{
			name: "github",
			user: goth.User{Provider: "github", Email: "a@acme.com", RawData: map[string]any{}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := joinKey(tt.user); got != tt.want {
				t.Errorf("joinKey() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestAuthCallbackMicrosoft verifies where a first Microsoft login lands when
// an organization has an auto-join rule for acme.com, by what Microsoft says
// about the person's tenant.
func TestAuthCallbackMicrosoft(t *testing.T) {
	const acme = `{"value":[{"verifiedDomains":[{"name":"acme.onmicrosoft.com"},{"name":"acme.com"}]}]}`
	tests := []struct {
		name         string
		signInName   string
		graphStatus  int
		graphBody    string
		wantStatus   int
		wantLocation string
		wantUser     bool
	}{
		{name: "colleague is asked", signInName: "new@acme.com", graphStatus: http.StatusOK, graphBody: acme, wantStatus: http.StatusSeeOther, wantLocation: joinPath},
		{name: "personal account", signInName: "new@acme.com", graphStatus: http.StatusForbidden, wantStatus: http.StatusSeeOther, wantLocation: "/", wantUser: true},
		{name: "personal account without organizations", signInName: "new@acme.com", graphStatus: http.StatusOK, graphBody: `{"value":[]}`, wantStatus: http.StatusSeeOther, wantLocation: "/", wantUser: true},
		{name: "public domain doesn't need Microsoft's answer", signInName: "new@outlook.com", graphStatus: http.StatusInternalServerError, wantStatus: http.StatusSeeOther, wantLocation: "/", wantUser: true},
		{name: "Microsoft is down", signInName: "new@acme.com", graphStatus: http.StatusServiceUnavailable, wantStatus: http.StatusBadRequest},
		{name: "Microsoft is throttling", signInName: "new@acme.com", graphStatus: http.StatusTooManyRequests, wantStatus: http.StatusBadRequest},
		{name: "malformed answer", signInName: "new@acme.com", graphStatus: http.StatusOK, graphBody: "<html>", wantStatus: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupSessions()
			h, queries := newTestHandlers(t)
			graph := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/organization" || r.Header.Get("Authorization") != "Bearer token" {
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.WriteHeader(tt.graphStatus)
				_, _ = w.Write([]byte(tt.graphBody))
			}))
			t.Cleanup(graph.Close)
			h.graphURL = graph.URL
			owner := createOwner(t, h)
			if _, err := queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
				Provider:       "microsoft",
				MatchValue:     "acme.com",
				OrganizationID: owner.OrganizationID,
				Role:           RoleMember,
			}); err != nil {
				t.Fatalf("CreateJoinRule: %v", err)
			}

			orig := gothic.CompleteUserAuth
			t.Cleanup(func() { gothic.CompleteUserAuth = orig })
			gothic.CompleteUserAuth = func(http.ResponseWriter, *http.Request) (goth.User, error) {
				return goth.User{
					Provider:    "microsoft",
					UserID:      "new-user-id",
					Email:       tt.signInName,
					Name:        "New",
					AccessToken: "token",
					RawData:     map[string]any{"userPrincipalName": tt.signInName},
				}, nil
			}

			rec := httptest.NewRecorder()
			h.AuthCallback(rec, httptest.NewRequest(http.MethodGet, "/auth/microsoft/callback", nil))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tt.wantStatus, rec.Body)
			}
			if got := rec.Header().Get("Location"); got != tt.wantLocation {
				t.Errorf("Location = %q, want %q", got, tt.wantLocation)
			}
			_, err := queries.GetUserByProvider(t.Context(), sqlcgen.GetUserByProviderParams{
				Provider:       "microsoft",
				ProviderUserID: "new-user-id",
			})
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("GetUserByProvider: %v", err)
			}
			if got := err == nil; got != tt.wantUser {
				t.Errorf("account created = %v, want %v", got, tt.wantUser)
			}
		})
	}
}

// TestAuthCallbackJoinRules verifies where a first login that isn't asked
// whether to join lands when the organization has an auto-join rule for
// acme.com.
func TestAuthCallbackJoinRules(t *testing.T) {
	tests := []struct {
		name     string
		email    string
		verified bool
		next     string
		wantJoin bool
		wantRole string
	}{
		{name: "other domain gets own org", email: "new@other.com", verified: true, wantRole: RoleOwner},
		{name: "unverified email gets own org", email: "new@acme.com", wantRole: RoleOwner},
		{name: "invite wins over rule", email: "new@acme.com", verified: true, next: "/invite/testtoken", wantJoin: true, wantRole: RoleAdmin},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupSessions()
			h, queries := newTestHandlers(t)
			owner := createOwner(t, h)
			if _, err := queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
				Provider:       "oidc1",
				MatchValue:     "acme.com",
				OrganizationID: owner.OrganizationID,
				Role:           RoleMember,
			}); err != nil {
				t.Fatalf("CreateJoinRule: %v", err)
			}
			if _, err := queries.CreateInvite(t.Context(), sqlcgen.CreateInviteParams{
				ID:             "invite-1",
				OrganizationID: owner.OrganizationID,
				Role:           RoleAdmin,
				Token:          "testtoken",
				CreatedBy:      owner.ID,
				ExpiresAt:      time.Now().Add(time.Hour),
			}); err != nil {
				t.Fatalf("CreateInvite: %v", err)
			}

			orig := gothic.CompleteUserAuth
			t.Cleanup(func() { gothic.CompleteUserAuth = orig })
			gothic.CompleteUserAuth = func(w http.ResponseWriter, r *http.Request) (goth.User, error) {
				return goth.User{
					Provider: "oidc1",
					UserID:   "new-user-id",
					Email:    tt.email,
					Name:     "New",
					RawData:  map[string]any{"email_verified": tt.verified},
				}, nil
			}

			req := httptest.NewRequest(http.MethodGet, "/auth/oidc1/callback", nil)
			if tt.next != "" {
				req.AddCookie(&http.Cookie{Name: nextCookieName, Value: tt.next})
			}
			rec := httptest.NewRecorder()
			h.AuthCallback(rec, req)
			if rec.Code != http.StatusSeeOther {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusSeeOther, rec.Body)
			}

			user, err := queries.GetUserByProvider(t.Context(), sqlcgen.GetUserByProviderParams{
				Provider:       "oidc1",
				ProviderUserID: "new-user-id",
			})
			if err != nil {
				t.Fatalf("GetUserByProvider: %v", err)
			}
			if joined := user.OrganizationID == owner.OrganizationID; joined != tt.wantJoin {
				t.Errorf("joined owner's organization = %v, want %v", joined, tt.wantJoin)
			}
			if user.Role != tt.wantRole {
				t.Errorf("Role = %q, want %q", user.Role, tt.wantRole)
			}
			if user.PendingApproval != 0 {
				t.Error("user is pending approval, want approved")
			}
		})
	}
}

func TestCreateJoinRule(t *testing.T) {
	tests := []struct {
		name       string
		role       string
		joinKey    string
		ownerKey   string
		takenByOrg bool
		wantStatus int
	}{
		{name: "admin at the owner's company", role: RoleAdmin, joinKey: "acme.com", ownerKey: "acme.com", wantStatus: http.StatusCreated},
		{name: "owner without company", role: RoleAdmin, joinKey: "acme.com", wantStatus: http.StatusForbidden},
		{name: "owner at another company", role: RoleAdmin, joinKey: "acme.com", ownerKey: "other.com", wantStatus: http.StatusForbidden},
		{name: "member", role: RoleMember, joinKey: "acme.com", ownerKey: "acme.com", wantStatus: http.StatusForbidden},
		{name: "login without company", role: RoleAdmin, ownerKey: "acme.com", wantStatus: http.StatusBadRequest},
		{name: "domain used by another org", role: RoleAdmin, joinKey: "acme.com", ownerKey: "acme.com", takenByOrg: true, wantStatus: http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, org, users := newOrgTestHandlers(t, RoleOwner, tt.role)
			setJoinKey(t, h, users[0], tt.ownerKey)
			caller := setJoinKey(t, h, users[1], tt.joinKey)
			if tt.takenByOrg {
				other := insertOrg(t, h.queries, "other")
				if _, err := h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
					Provider: caller.Provider, MatchValue: tt.joinKey, OrganizationID: other.ID, Role: RoleMember,
				}); err != nil {
					t.Fatalf("CreateJoinRule: %v", err)
				}
			}

			rec := httptest.NewRecorder()
			h.ListJoinRules(rec, withTestUser(httptest.NewRequest(http.MethodGet, "/api/join-rules", nil), caller))
			var list struct {
				Claimable *joinRule `json:"claimable"`
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil {
				t.Fatal(err)
			}
			// A domain another organization uses is only refused on creation.
			wantClaimable := tt.wantStatus == http.StatusCreated || tt.takenByOrg
			if (list.Claimable != nil) != wantClaimable {
				t.Errorf("claimable = %+v, want one: %v", list.Claimable, wantClaimable)
			}

			rec = httptest.NewRecorder()
			h.CreateJoinRule(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/api/join-rules", nil), caller))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tt.wantStatus, rec.Body)
			}

			rules, err := h.queries.ListJoinRulesByOrganization(t.Context(), org.ID)
			if err != nil {
				t.Fatal(err)
			}
			if wantRules := tt.wantStatus == http.StatusCreated; (len(rules) == 1) != wantRules {
				t.Errorf("org has %d rules, want a rule: %v", len(rules), wantRules)
			}
		})
	}
}

// setJoinKey records that user's login proves the company domain key.
func setJoinKey(t *testing.T, h *Handlers, user sqlcgen.User, key string) sqlcgen.User {
	t.Helper()
	if err := h.queries.UpdateUserProfile(t.Context(), sqlcgen.UpdateUserProfileParams{
		Email: user.Email, Name: user.Name, JoinKey: key, ID: user.ID,
	}); err != nil {
		t.Fatalf("UpdateUserProfile: %v", err)
	}
	user.JoinKey = key
	return user
}

func TestTransferOwnershipJoinRules(t *testing.T) {
	tests := []struct {
		name        string
		newOwnerKey string
		wantRules   int
	}{
		{name: "same company keeps auto-join", newOwnerKey: "acme.com", wantRules: 1},
		{name: "other company turns it off", newOwnerKey: "other.com"},
		{name: "no company turns it off"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, org, users := newOrgTestHandlers(t, RoleOwner, RoleAdmin)
			owner := setJoinKey(t, h, users[0], "acme.com")
			newOwner := setJoinKey(t, h, users[1], tt.newOwnerKey)
			other := insertOrg(t, h.queries, "other")
			for domain, orgID := range map[string]string{"acme.com": org.ID, "unrelated.com": other.ID} {
				if _, err := h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
					Provider: "oidc1", MatchValue: domain, OrganizationID: orgID, Role: RoleMember,
				}); err != nil {
					t.Fatalf("CreateJoinRule: %v", err)
				}
			}

			body := strings.NewReader(`{"memberId":"` + newOwner.ID + `"}`)
			rec := httptest.NewRecorder()
			h.TransferOwnership(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/api/members/transfer-ownership", body), owner))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
			}

			for orgID, want := range map[string]int{org.ID: tt.wantRules, other.ID: 1} {
				rules, err := h.queries.ListJoinRulesByOrganization(t.Context(), orgID)
				if err != nil {
					t.Fatal(err)
				}
				if len(rules) != want {
					t.Errorf("org %s has %d rules, want %d", orgID, len(rules), want)
				}
			}
		})
	}
}

func TestDeleteJoinRule(t *testing.T) {
	h, org, users := newOrgTestHandlers(t, RoleOwner)
	other := insertOrg(t, h.queries, "other")
	for _, orgID := range []string{org.ID, other.ID} {
		if _, err := h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
			Provider: "oidc1", MatchValue: "acme.com." + orgID, OrganizationID: orgID, Role: RoleMember,
		}); err != nil {
			t.Fatalf("CreateJoinRule: %v", err)
		}
	}
	tests := []struct {
		name       string
		domain     string
		wantStatus int
	}{
		{name: "own rule", domain: "acme.com." + org.ID, wantStatus: http.StatusOK},
		{name: "other org's rule", domain: "acme.com." + other.ID, wantStatus: http.StatusNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodDelete, "/api/join-rules/oidc1/"+tt.domain, nil)
			req.SetPathValue("provider", "oidc1")
			req.SetPathValue("domain", tt.domain)
			rec := httptest.NewRecorder()
			h.DeleteJoinRule(rec, withTestUser(req, users[0]))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tt.wantStatus, rec.Body)
			}
		})
	}
	if _, err := h.queries.GetJoinRule(t.Context(), sqlcgen.GetJoinRuleParams{Provider: "oidc1", MatchValue: "acme.com." + other.ID}); err != nil {
		t.Errorf("other org's rule: %v, want it kept", err)
	}
}

func TestApproveMember(t *testing.T) {
	tests := []struct {
		name        string
		callerRole  string
		wantStatus  int
		wantPending bool
	}{
		{name: "admin approves", callerRole: RoleAdmin, wantStatus: http.StatusOK},
		{name: "member can't", callerRole: RoleMember, wantStatus: http.StatusForbidden, wantPending: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, org, users := newOrgTestHandlers(t, tt.callerRole)
			pending := insertPendingUser(t, h.queries.Queries, org.ID)

			req := httptest.NewRequest(http.MethodPost, "/api/members/"+pending.ID+"/approve", nil)
			req.SetPathValue("id", pending.ID)
			rec := httptest.NewRecorder()
			h.ApproveMember(rec, withTestUser(req, users[0]))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tt.wantStatus, rec.Body)
			}
			got, err := h.queries.GetUserByID(t.Context(), pending.ID)
			if err != nil {
				t.Fatal(err)
			}
			if (got.PendingApproval != 0) != tt.wantPending {
				t.Errorf("pending = %v, want %v", got.PendingApproval != 0, tt.wantPending)
			}
		})
	}
}

func TestRequireActive(t *testing.T) {
	tests := []struct {
		name       string
		pending    int64
		suspended  int64
		wantStatus int
	}{
		{name: "active", wantStatus: http.StatusNoContent},
		{name: "pending", pending: 1, wantStatus: http.StatusForbidden},
		{name: "suspended", suspended: 1, wantStatus: http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _ := newTestHandlers(t)
			next := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }
			rec := httptest.NewRecorder()
			h.RequireActive(next)(rec, withTestUser(httptest.NewRequest(http.MethodGet, "/api/machines", nil), sqlcgen.User{PendingApproval: tt.pending, Suspended: tt.suspended}))
			if rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d", rec.Code, tt.wantStatus)
			}
		})
	}
}

// TestFinishLoginRejectsPendingOIDCAuthRequest verifies that a member
// waiting for approval can't sign in to the organization's headscale.
func TestFinishLoginRejectsPendingOIDCAuthRequest(t *testing.T) {
	setupSessions()
	h, queries := newTestHandlers(t)
	storage := newTestOIDCStorage(t, queries.Queries)
	h.oidc = storage

	org := insertOrg(t, queries, "acme")
	member := insertPendingUser(t, queries.Queries, org.ID)
	client := insertTestOIDCClient(t, queries.Queries, member.OrganizationID)
	authReq, err := storage.CreateAuthRequest(t.Context(), &oidc.AuthRequest{
		ClientID:     client.ClientID,
		RedirectURI:  "https://acme.example.com/oidc/callback",
		ResponseType: oidc.ResponseTypeCode,
		Scopes:       []string{oidc.ScopeOpenID},
	}, "")
	if err != nil {
		t.Fatalf("CreateAuthRequest: %v", err)
	}

	rec := httptest.NewRecorder()
	err = h.finishLogin(rec, httptest.NewRequest(http.MethodGet, "/auth/callback", nil), member, "/authorize/callback?id="+authReq.GetID())
	if !errors.Is(err, auth.ErrPendingApproval) {
		t.Fatalf("finishLogin = %v, want ErrPendingApproval", err)
	}
}

// insertPendingUser inserts a member of orgID waiting for approval, as a
// sign-up through a join rule creates.
func insertPendingUser(t *testing.T, q *sqlcgen.Queries, orgID string) sqlcgen.User {
	t.Helper()
	id := xid.New().String()
	user, err := q.CreateUser(t.Context(), sqlcgen.CreateUserParams{
		ID:              id,
		OrganizationID:  orgID,
		Role:            RoleMember,
		Provider:        "oidc1",
		ProviderUserID:  id,
		Email:           id + "@acme.com",
		HeadscaleUserID: "hs-" + id,
		PendingApproval: 1,
	})
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	return user
}
