package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGetAuthRestrictionsDefaultsToEmpty(t *testing.T) {
	h, _, users := newOrgTestHandlers(t, RoleMember)
	member := users[0]

	req := withTestUser(httptest.NewRequest(http.MethodGet, "/api/auth-restrictions", nil), member)
	rec := httptest.NewRecorder()
	h.GetAuthRestrictions(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d, body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}
	var resp struct {
		Domains   []string `json:"domains"`
		Groups    []string `json:"groups"`
		Users     []string `json:"users"`
		Notes     string   `json:"notes"`
		CanManage bool     `json:"canManage"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if resp.CanManage {
		t.Error("canManage = true for a plain member, want false")
	}
	if len(resp.Domains) != 0 || len(resp.Groups) != 0 || len(resp.Users) != 0 {
		t.Errorf("default allowlist isn't empty: %+v", resp)
	}
	if resp.Notes != "" {
		t.Errorf("notes = %q, want empty", resp.Notes)
	}
}

func TestUpdateAuthRestrictionsRequiresManager(t *testing.T) {
	h, _, users := newOrgTestHandlers(t, RoleMember)
	member := users[0]

	body := `{"domains":["example.com"]}`
	req := withTestUser(httptest.NewRequest(http.MethodPut, "/api/auth-restrictions", strings.NewReader(body)), member)
	rec := httptest.NewRecorder()
	h.UpdateAuthRestrictions(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestUpdateAuthRestrictionsRejectsOversizedNotes(t *testing.T) {
	h, _, users := newOrgTestHandlers(t, RoleOwner)
	owner := users[0]

	body, err := json.Marshal(map[string]any{
		"domains": []string{},
		"groups":  []string{},
		"users":   []string{},
		"notes":   strings.Repeat("a", maxAuthRestrictionsNotesLen+1),
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := withTestUser(httptest.NewRequest(http.MethodPut, "/api/auth-restrictions", strings.NewReader(string(body))), owner)
	rec := httptest.NewRecorder()
	h.UpdateAuthRestrictions(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d, body=%s", rec.Code, http.StatusBadRequest, rec.Body.String())
	}
}

func TestUpdateAuthRestrictionsRejectsInvalidEntries(t *testing.T) {
	tests := []struct {
		name    string
		domains []string
		groups  []string
		users   []string
	}{
		{"invalid domain", []string{"not a domain!"}, nil, nil},
		{"duplicate domain", []string{"example.com", "EXAMPLE.com"}, nil, nil},
		{"blank group", nil, []string{"  "}, nil},
		{"duplicate group", nil, []string{"group:eng", "group:eng"}, nil},
		{"invalid user", nil, nil, []string{"not-an-email"}},
		{"user with display name", nil, nil, []string{"Alice <alice@example.com>"}},
		{"duplicate user", nil, nil, []string{"alice@example.com", "ALICE@example.com"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, _, users := newOrgTestHandlers(t, RoleOwner)
			owner := users[0]

			body, err := json.Marshal(map[string]any{
				"domains": tt.domains,
				"groups":  tt.groups,
				"users":   tt.users,
				"notes":   "",
			})
			if err != nil {
				t.Fatalf("marshal: %v", err)
			}
			req := withTestUser(httptest.NewRequest(http.MethodPut, "/api/auth-restrictions", strings.NewReader(string(body))), owner)
			rec := httptest.NewRecorder()
			h.UpdateAuthRestrictions(rec, req)

			if rec.Code != http.StatusBadRequest {
				t.Errorf("status = %d, want %d, body=%s", rec.Code, http.StatusBadRequest, rec.Body.String())
			}
		})
	}
}

func TestUpdateAuthRestrictionsPersistsAndReturnsOK(t *testing.T) {
	h, _, users := newOrgTestHandlers(t, RoleOwner)
	owner := users[0]

	body, err := json.Marshal(map[string]any{
		"domains": []string{"example.com"},
		"groups":  []string{"group:eng"},
		"users":   []string{"alice@example.com"},
		"notes":   "remember to review this quarterly",
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	req := withTestUser(httptest.NewRequest(http.MethodPut, "/api/auth-restrictions", strings.NewReader(string(body))), owner)
	rec := httptest.NewRecorder()
	h.UpdateAuthRestrictions(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want %d, body=%s", rec.Code, http.StatusOK, rec.Body.String())
	}

	getReq := withTestUser(httptest.NewRequest(http.MethodGet, "/api/auth-restrictions", nil), owner)
	getRec := httptest.NewRecorder()
	h.GetAuthRestrictions(getRec, getReq)

	var resp struct {
		Domains   []string `json:"domains"`
		Groups    []string `json:"groups"`
		Users     []string `json:"users"`
		Notes     string   `json:"notes"`
		CanManage bool     `json:"canManage"`
	}
	if err := json.Unmarshal(getRec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if !equalStrings(resp.Domains, []string{"example.com"}) {
		t.Errorf("domains = %v, want [example.com]", resp.Domains)
	}
	if !equalStrings(resp.Groups, []string{"group:eng"}) {
		t.Errorf("groups = %v, want [group:eng]", resp.Groups)
	}
	if !equalStrings(resp.Users, []string{"alice@example.com"}) {
		t.Errorf("users = %v, want [alice@example.com]", resp.Users)
	}
	if resp.Notes != "remember to review this quarterly" {
		t.Errorf("notes = %q, want %q", resp.Notes, "remember to review this quarterly")
	}
	if !resp.CanManage {
		t.Error("canManage = false for an owner, want true")
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
