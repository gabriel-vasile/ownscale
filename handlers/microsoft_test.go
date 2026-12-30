package handlers

import (
	"database/sql"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/markbates/goth"
	"github.com/markbates/goth/gothic"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/dbtest"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
)

const (
	microsoftUserID = "0a21f0f2-8d2a-4f8e-bf98-7363c4aed4ef"
	acmeTenant      = "aaaaaaaa-0000-4000-8000-000000000001"
	otherTenant     = "bbbbbbbb-0000-4000-8000-000000000002"
)

// signInWithMicrosoft signs in microsoftUserID as signInName of tenant.
func signInWithMicrosoft(t *testing.T, h *Handlers, signInName, tenant string) *httptest.ResponseRecorder {
	t.Helper()
	orig := gothic.CompleteUserAuth
	defer func() { gothic.CompleteUserAuth = orig }()
	gothic.CompleteUserAuth = func(http.ResponseWriter, *http.Request) (goth.User, error) {
		return goth.User{
			Provider: "microsoft",
			UserID:   microsoftUserID,
			Email:    signInName,
			Name:     "New",
			RawData:  map[string]any{"userPrincipalName": signInName, auth.MicrosoftTenantKey: tenant},
		}, nil
	}
	rec := httptest.NewRecorder()
	h.AuthCallback(rec, httptest.NewRequest(http.MethodGet, "/auth/microsoft/callback", nil))
	return rec
}

func createMicrosoftRule(t *testing.T, h *Handlers, domain, tenant, orgID string) {
	t.Helper()
	if _, err := h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
		Provider: "microsoft", MatchValue: domain, TenantID: tenant, OrganizationID: orgID, Role: RoleMember,
	}); err != nil {
		t.Fatalf("CreateJoinRule: %v", err)
	}
}

func getMicrosoftUser(t *testing.T, h *Handlers) (sqlcgen.User, error) {
	t.Helper()
	return h.queries.GetUserByProvider(t.Context(), sqlcgen.GetUserByProviderParams{
		Provider: "microsoft", ProviderUserID: microsoftUserID,
	})
}

// TestAuthCallbackMicrosoft verifies where a first Microsoft login lands when
// an organization has an auto-join rule for acme.com.
func TestAuthCallbackMicrosoft(t *testing.T) {
	tests := []struct {
		name       string
		signInName string
		tenant     string
		ruleTenant string
		// wantAsked is whether they're asked to join, instead of getting an
		// organization of their own.
		wantAsked bool
	}{
		{name: "colleague", signInName: "new@acme.com", tenant: acmeTenant, ruleTenant: acmeTenant, wantAsked: true},
		{name: "colleague at another domain", signInName: "new@acme.de", tenant: acmeTenant, ruleTenant: acmeTenant, wantAsked: true},
		{name: "colleague without a domain", signInName: "new@acme.onmicrosoft.com", tenant: acmeTenant, ruleTenant: acmeTenant, wantAsked: true},
		{name: "another company", signInName: "new@evil.com", tenant: otherTenant, ruleTenant: acmeTenant},
		{name: "another tenant with the domain", signInName: "new@acme.com", tenant: otherTenant, ruleTenant: acmeTenant},
		{name: "guest", signInName: "new_evil.com#EXT#@acme.onmicrosoft.com", tenant: acmeTenant, ruleTenant: acmeTenant},
		{name: "personal account", signInName: "new@acme.com", tenant: auth.MicrosoftPersonalTenantID, ruleTenant: acmeTenant},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupSessions()
			h, _ := newTestHandlers(t)
			createMicrosoftRule(t, h, "acme.com", tt.ruleTenant, createOwner(t, h).OrganizationID)

			rec := signInWithMicrosoft(t, h, tt.signInName, tt.tenant)
			want := "/"
			if tt.wantAsked {
				want = joinPath
			}
			if got := rec.Header().Get("Location"); rec.Code != http.StatusSeeOther || got != want {
				t.Fatalf("AuthCallback = %d to %q, want %q; body=%s", rec.Code, got, want, rec.Body)
			}
			_, err := getMicrosoftUser(t, h)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				t.Fatalf("GetUserByProvider: %v", err)
			}
			if created := err == nil; created == tt.wantAsked {
				t.Errorf("account created = %v, want %v", created, !tt.wantAsked)
			}
		})
	}
}

// TestMicrosoftCreateJoinRule: a tenant has auto-join in one organization.
func TestMicrosoftCreateJoinRule(t *testing.T) {
	tests := []struct {
		name string
		// ruleDomain and ruleTenant are of another organization's rule.
		ruleDomain string
		ruleTenant string
		wantStatus int
	}{
		{name: "free", ruleDomain: "evil.com", ruleTenant: otherTenant, wantStatus: http.StatusCreated},
		{name: "tenant used at another domain", ruleDomain: "acme.de", ruleTenant: acmeTenant, wantStatus: http.StatusConflict},
		{name: "domain used by another tenant", ruleDomain: "acme.onmicrosoft.com", ruleTenant: otherTenant, wantStatus: http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupSessions()
			h, _ := newTestHandlers(t)
			signInWithMicrosoft(t, h, "new@acme.onmicrosoft.com", acmeTenant)
			owner, err := getMicrosoftUser(t, h)
			if err != nil {
				t.Fatalf("GetUserByProvider: %v", err)
			}
			createMicrosoftRule(t, h, tt.ruleDomain, tt.ruleTenant, createOwner(t, h).OrganizationID)

			rec := httptest.NewRecorder()
			h.CreateJoinRule(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/api/join-rules", nil), owner))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tt.wantStatus, rec.Body)
			}
			rules, err := h.queries.ListJoinRulesByOrganization(t.Context(), owner.OrganizationID)
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantStatus == http.StatusCreated && (len(rules) != 1 || rules[0].TenantID != acmeTenant) {
				t.Errorf("rules = %+v, want one for the tenant", rules)
			}
		})
	}
}

// connectEntra connects orgID's directory, which signs in with "entra".
func connectEntra(t *testing.T, h *Handlers, orgID string) {
	t.Helper()
	if err := h.queries.SetDirectoryToken(t.Context(), sqlcgen.SetDirectoryTokenParams{
		OrganizationID: orgID, Provider: "microsoft", TokenHash: hashDirectoryToken("entra"),
	}); err != nil {
		t.Fatalf("SetDirectoryToken: %v", err)
	}
}

// TestMicrosoftTransferOwnership: auto-join and the directory survive a
// transfer to somebody at another domain of the company, even if they last
// signed in before auto-join was on.
func TestMicrosoftTransferOwnership(t *testing.T) {
	tests := []struct {
		name       string
		signInName string
		tenant     string
		wantKept   bool
	}{
		{name: "same domain", signInName: "new@acme.com", tenant: acmeTenant, wantKept: true},
		{name: "another domain", signInName: "new@acme.de", tenant: acmeTenant, wantKept: true},
		{name: "without a domain", signInName: "new@acme.onmicrosoft.com", tenant: acmeTenant, wantKept: true},
		{name: "another company", signInName: "new@evil.com", tenant: otherTenant},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupSessions()
			h, _ := newTestHandlers(t)
			// They get an organization of their own, with nobody else in it.
			signInWithMicrosoft(t, h, tt.signInName, tt.tenant)
			newOwner, err := getMicrosoftUser(t, h)
			if err != nil {
				t.Fatalf("GetUserByProvider: %v", err)
			}
			orgID := newOwner.OrganizationID
			createMicrosoftRule(t, h, "acme.com", acmeTenant, orgID)
			connectEntra(t, h, orgID)
			previous := dbtest.CreateUser(t, h.queries.Queries, orgID, RoleAdmin)

			if err := h.swapOwner(t.Context(), previous.ID, newOwner); err != nil {
				t.Fatalf("swapOwner: %v", err)
			}
			rules, err := h.queries.ListJoinRulesByOrganization(t.Context(), orgID)
			if err != nil {
				t.Fatal(err)
			}
			if kept := len(rules) == 1; kept != tt.wantKept {
				t.Errorf("auto-join kept = %v, want %v", kept, tt.wantKept)
			}
			_, err = h.queries.GetDirectoryConnection(t.Context(), orgID)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				t.Fatal(err)
			}
			if kept := err == nil; kept != tt.wantKept {
				t.Errorf("directory kept = %v, want %v", kept, tt.wantKept)
			}
		})
	}
}

func TestClaimableDomain(t *testing.T) {
	com := sqlcgen.User{Provider: "microsoft", JoinKey: "acme.com", TenantID: acmeTenant}
	de := sqlcgen.User{Provider: "microsoft", JoinKey: "acme.de", TenantID: acmeTenant}
	google := sqlcgen.User{Provider: "google", JoinKey: "acme.com"}
	stranger := sqlcgen.User{Provider: "microsoft", JoinKey: "evil.com", TenantID: otherTenant}
	personal := sqlcgen.User{Provider: "microsoft"}
	tests := []struct {
		name          string
		caller, owner sqlcgen.User
		rules         []sqlcgen.OrgJoinRule
		want          string
	}{
		{name: "owner", caller: de, owner: de, want: "acme.de"},
		{name: "colleague at another domain", caller: de, owner: com, want: "acme.com"},
		{name: "colleague at another provider", caller: google, owner: com, want: "acme.com"},
		{name: "colleague at another provider and domain", caller: google, owner: de},
		{name: "stranger", caller: stranger, owner: com},
		{name: "personal accounts", caller: personal, owner: personal},
		{name: "existing rule for another domain", caller: de, owner: de, rules: []sqlcgen.OrgJoinRule{{Provider: "microsoft", MatchValue: "acme.com", TenantID: acmeTenant}}, want: "acme.com"},
		{name: "existing rule for another provider", caller: de, owner: de, rules: []sqlcgen.OrgJoinRule{{Provider: "google", MatchValue: "acme.com"}}, want: "acme.de"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := claimableDomain(tt.caller, tt.owner, tt.rules); got != tt.want {
				t.Errorf("claimableDomain() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestMicrosoftSCIMCreate sends the user in Microsoft's documentation.
func TestMicrosoftSCIMCreate(t *testing.T) {
	h, _ := newTestHandlers(t)
	orgID := createOwner(t, h).OrganizationID
	createMicrosoftRule(t, h, "acme.com", acmeTenant, orgID)
	connectEntra(t, h, orgID)
	created := mustCallSCIM(t, h, "entra", http.MethodPost, "/Users", `{
		"schemas": ["urn:ietf:params:scim:schemas:core:2.0:User", "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"],
		"externalId": "`+microsoftUserID+`",
		"userName": "new@acme.com",
		"active": true,
		"emails": [{"primary": true, "type": "work", "value": "new@acme.com"}],
		"meta": {"resourceType": "User"},
		"name": {"formatted": "New Person", "familyName": "Person", "givenName": "New"},
		"roles": []
	}`, http.StatusCreated)
	if u := getUser(t, h, created.ID); u.ProviderUserID != microsoftUserID || u.DirectoryUserName != "new@acme.com" || u.Name != "New Person" || u.Email != "new@acme.com" || u.Suspended != 0 {
		t.Errorf("user = %+v", u)
	}
}

// TestMicrosoftDirectory: people sign in to the account Entra created, at any
// of the company's domains, and nobody else does.
func TestMicrosoftDirectory(t *testing.T) {
	tests := []struct {
		name       string
		externalID string
		signInName string
		tenant     string
		wantStatus int
		wantKept   bool
	}{
		{name: "colleague", externalID: microsoftUserID, signInName: "new@acme.com", tenant: acmeTenant, wantStatus: http.StatusCreated, wantKept: true},
		{name: "ID in upper case", externalID: strings.ToUpper(microsoftUserID), signInName: "new@acme.com", tenant: acmeTenant, wantStatus: http.StatusCreated, wantKept: true},
		{name: "colleague at another domain", externalID: microsoftUserID, signInName: "new@acme.de", tenant: acmeTenant, wantStatus: http.StatusCreated, wantKept: true},
		{name: "colleague without a domain", externalID: microsoftUserID, signInName: "new@acme.onmicrosoft.com", tenant: acmeTenant, wantStatus: http.StatusCreated, wantKept: true},
		{name: "stranger", externalID: microsoftUserID, signInName: "new@evil.com", tenant: otherTenant, wantStatus: http.StatusCreated},
		{name: "not an object ID", externalID: "new", wantStatus: http.StatusBadRequest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			setupSessions()
			h, _ := newTestHandlers(t)
			owner := createOwner(t, h)
			createMicrosoftRule(t, h, "acme.com", acmeTenant, owner.OrganizationID)
			connectEntra(t, h, owner.OrganizationID)
			created := mustCallSCIM(t, h, "entra", http.MethodPost, "/Users", userPrefix+`"externalId":"`+tt.externalID+`","userName":"new","active":"True"}`, tt.wantStatus)
			if tt.wantStatus != http.StatusCreated {
				return
			}
			// Entra finds and updates them with the ID it sent.
			filter := "?filter=" + url.QueryEscape(`externalId eq "`+tt.externalID+`"`)
			if found := mustCallSCIM(t, h, "entra", http.MethodGet, "/Users"+filter, "", http.StatusOK); len(found.Resources) != 1 {
				t.Errorf("found %d users by externalId, want 1", len(found.Resources))
			}
			mustCallSCIM(t, h, "entra", http.MethodPut, "/Users/"+created.ID, userPrefix+`"externalId":"`+tt.externalID+`","userName":"new"}`, http.StatusOK)
			if rec := signInWithMicrosoft(t, h, tt.signInName, tt.tenant); rec.Header().Get("Location") != "/" {
				t.Fatalf("AuthCallback = %d to %q", rec.Code, rec.Header().Get("Location"))
			}
			u, err := getMicrosoftUser(t, h)
			if err != nil {
				t.Fatalf("GetUserByProvider: %v", err)
			}
			if kept := u.ID == created.ID; kept != tt.wantKept {
				t.Errorf("signed in to the directory's account = %v, want %v", kept, tt.wantKept)
			}
			if inOrg := u.OrganizationID == owner.OrganizationID; inOrg != tt.wantKept {
				t.Errorf("in the directory's organization = %v, want %v", inOrg, tt.wantKept)
			}
		})
	}
}
