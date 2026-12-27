package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/markbates/goth"
	"github.com/markbates/goth/gothic"

	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl/hstest"
)

// beginPendingSignUp signs in someone new at acme.com, which has an
// auto-join rule for orgID, and returns the cookie of their pending sign-up.
func beginPendingSignUp(t *testing.T, h *Handlers, orgID string) *http.Cookie {
	t.Helper()
	if _, err := h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
		Provider: "oidc", MatchValue: "acme.com", CompanyName: "acme.com", OrganizationID: orgID, Role: RoleMember,
	}); err != nil {
		t.Fatalf("CreateJoinRule: %v", err)
	}
	orig := gothic.CompleteUserAuth
	t.Cleanup(func() { gothic.CompleteUserAuth = orig })
	gothic.CompleteUserAuth = func(http.ResponseWriter, *http.Request) (goth.User, error) {
		return goth.User{
			Provider: "oidc",
			UserID:   "new-user-id",
			Email:    "new@acme.com",
			Name:     "New",
			RawData:  map[string]any{"email_verified": true, "groups": []any{"eng"}},
		}, nil
	}
	rec := httptest.NewRecorder()
	h.AuthCallback(rec, httptest.NewRequest(http.MethodGet, "/auth/oidc/callback", nil))
	if loc := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || loc != joinPath {
		t.Fatalf("AuthCallback = %d to %q, want %d to %q", rec.Code, loc, http.StatusSeeOther, joinPath)
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == pendingSignUpCookie {
			return c
		}
	}
	t.Fatal("AuthCallback set no pending sign-up cookie")
	return nil
}

func completePendingSignUp(t *testing.T, h *Handlers, cookie *http.Cookie, choice, orgID string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/api/pending-signup", strings.NewReader(`{"choice":"`+choice+`","organizationId":"`+orgID+`"}`))
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	h.CompletePendingSignUp(rec, req)
	return rec
}

func newSignUpUser(t *testing.T, h *Handlers) (sqlcgen.User, error) {
	t.Helper()
	return h.queries.GetUserByProvider(t.Context(), sqlcgen.GetUserByProviderParams{
		Provider: "oidc", ProviderUserID: "new-user-id",
	})
}

func TestCompletePendingSignUp(t *testing.T) {
	tests := []struct {
		name        string
		choice      string
		wantJoin    bool
		wantRole    string
		wantPending bool
	}{
		{name: "join", choice: signUpChoiceJoin, wantJoin: true, wantRole: RoleMember, wantPending: true},
		{name: "own organization", choice: signUpChoiceNewOrg, wantRole: RoleOwner},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupSessions()
			h, _ := newTestHandlers(t)
			owner := createOwner(t, h)
			cookie := beginPendingSignUp(t, h, owner.OrganizationID)
			if _, err := newSignUpUser(t, h); err == nil {
				t.Fatal("an account exists before the person chose")
			}

			rec := completePendingSignUp(t, h, cookie, tt.choice, owner.OrganizationID)
			if rec.Code != http.StatusCreated {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, http.StatusCreated, rec.Body)
			}
			signedIn := false
			for _, c := range rec.Result().Cookies() {
				signedIn = signedIn || c.Name == "__Host-"+gothic.SessionName && c.MaxAge > 0
			}
			if !signedIn {
				t.Error("no session cookie set")
			}

			user, err := newSignUpUser(t, h)
			if err != nil {
				t.Fatalf("GetUserByProvider: %v", err)
			}
			if joined := user.OrganizationID == owner.OrganizationID; joined != tt.wantJoin {
				t.Errorf("joined owner's organization = %v, want %v", joined, tt.wantJoin)
			}
			if user.Role != tt.wantRole {
				t.Errorf("Role = %q, want %q", user.Role, tt.wantRole)
			}
			if pending := user.PendingApproval != 0; pending != tt.wantPending {
				t.Errorf("pending = %v, want %v", pending, tt.wantPending)
			}
			if user.UpstreamGroups != `["eng"]` {
				t.Errorf("UpstreamGroups = %s, want the login's groups", user.UpstreamGroups)
			}

			if rec := completePendingSignUp(t, h, cookie, tt.choice, owner.OrganizationID); rec.Code != http.StatusNotFound {
				t.Errorf("second submit: status = %d, want %d", rec.Code, http.StatusNotFound)
			}
		})
	}
}

func TestCompletePendingSignUpRejects(t *testing.T) {
	setupSessions()
	h, _ := newTestHandlers(t)
	owner := createOwner(t, h)
	cookie := beginPendingSignUp(t, h, owner.OrganizationID)
	tests := []struct {
		name       string
		cookie     *http.Cookie
		choice     string
		wantStatus int
	}{
		{name: "no cookie", choice: signUpChoiceJoin, wantStatus: http.StatusNotFound},
		{name: "unknown token", cookie: &http.Cookie{Name: pendingSignUpCookie, Value: "x"}, choice: signUpChoiceJoin, wantStatus: http.StatusNotFound},
		{name: "unknown choice", cookie: cookie, choice: "x", wantStatus: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if rec := completePendingSignUp(t, h, tt.cookie, tt.choice, owner.OrganizationID); rec.Code != tt.wantStatus {
				t.Errorf("status = %d, want %d; body=%s", rec.Code, tt.wantStatus, rec.Body)
			}
			if _, err := newSignUpUser(t, h); err == nil {
				t.Error("an account was created")
			}
		})
	}
}

// TestCompletePendingSignUpRuleMoved verifies nobody joins an organization
// other than the one they were shown, and can still create their own.
func TestCompletePendingSignUpRuleMoved(t *testing.T) {
	setupSessions()
	h, _ := newTestHandlers(t)
	owner, other := createOwner(t, h), createOwner(t, h)
	cookie := beginPendingSignUp(t, h, owner.OrganizationID)
	if _, err := h.queries.DeleteJoinRule(t.Context(), sqlcgen.DeleteJoinRuleParams{
		OrganizationID: owner.OrganizationID, Provider: "oidc", MatchValue: "acme.com",
	}); err != nil {
		t.Fatalf("DeleteJoinRule: %v", err)
	}
	if _, err := h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
		Provider: "oidc", MatchValue: "acme.com", OrganizationID: other.OrganizationID, Role: RoleMember,
	}); err != nil {
		t.Fatalf("CreateJoinRule: %v", err)
	}

	if rec := completePendingSignUp(t, h, cookie, signUpChoiceJoin, owner.OrganizationID); rec.Code != http.StatusGone {
		t.Fatalf("join: status = %d, want %d; body=%s", rec.Code, http.StatusGone, rec.Body)
	}
	if rec := completePendingSignUp(t, h, cookie, signUpChoiceNewOrg, owner.OrganizationID); rec.Code != http.StatusCreated {
		t.Fatalf("new-org: status = %d, want %d; body=%s", rec.Code, http.StatusCreated, rec.Body)
	}
}

// TestCompletePendingSignUpMaxOrgs verifies someone refused their own
// organization can still ask to join.
func TestCompletePendingSignUpMaxOrgs(t *testing.T) {
	setupSessions()
	h, _ := newTestHandlersWithConfig(t, "", hstest.TempDir(t), func(c *config.Config) { c.MaxOrgs = 1 })
	owner := createOwner(t, h)
	cookie := beginPendingSignUp(t, h, owner.OrganizationID)

	if rec := completePendingSignUp(t, h, cookie, signUpChoiceNewOrg, owner.OrganizationID); rec.Code != http.StatusForbidden {
		t.Fatalf("new-org: status = %d, want %d; body=%s", rec.Code, http.StatusForbidden, rec.Body)
	}
	if rec := completePendingSignUp(t, h, cookie, signUpChoiceJoin, owner.OrganizationID); rec.Code != http.StatusCreated {
		t.Fatalf("join: status = %d, want %d; body=%s", rec.Code, http.StatusCreated, rec.Body)
	}
}

func TestGetPendingSignUp(t *testing.T) {
	setupSessions()
	h, queries := newTestHandlersWithBaseDomain(t, testBaseDomain)
	owner := createOwner(t, h)
	org, err := queries.GetOrganization(t.Context(), owner.OrganizationID)
	if err != nil {
		t.Fatalf("GetOrganization: %v", err)
	}
	cookie := beginPendingSignUp(t, h, org.ID)

	req := httptest.NewRequest(http.MethodGet, "/api/pending-signup", nil)
	req.AddCookie(cookie)
	rec := httptest.NewRecorder()
	h.GetPendingSignUp(rec, req)
	var got struct {
		Email         string
		Organizations []pendingSignUpOrganization
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("status = %d, decode %s: %v", rec.Code, rec.Body, err)
	}
	if len(got.Organizations) != 1 {
		t.Fatalf("got %+v, want one organization", got)
	}
	shown := got.Organizations[0]
	if got.Email != "new@acme.com" || shown.Company != "acme.com" {
		t.Errorf("got %q from %q, want new@acme.com from acme.com", got.Email, shown.Company)
	}
	if want := org.Subdomain + "." + testBaseDomain; shown.Domain != want {
		t.Errorf("Domain = %q, want %q", shown.Domain, want)
	}
	if len(shown.Owners) != 1 || shown.Owners[0].Email != owner.Email {
		t.Errorf("Owners = %+v, want only %s", shown.Owners, owner.Email)
	}
}
