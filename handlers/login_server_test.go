package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestUpdateLoginServer(t *testing.T) {
	tests := []struct {
		name       string
		role       string
		subdomain  string
		machine    bool
		wantStatus int
	}{
		{name: "manager renames", role: RoleAdmin, subdomain: "acmeteam", wantStatus: http.StatusOK},
		{name: "member", role: RoleMember, subdomain: "acmeteam", wantStatus: http.StatusForbidden},
		{name: "look-alike", role: RoleOwner, subdomain: "c0nsole", wantStatus: http.StatusBadRequest},
		{name: "has machines", role: RoleOwner, subdomain: "acmeteam", machine: true, wantStatus: http.StatusConflict},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h, o := newRealOrgTestHandlers(t)
			caller := o.createMember(t, h, tt.role, "github", "alice@acme.com", true)
			if tt.machine {
				o.registerMachine(t, caller, "laptop")
			}

			body := strings.NewReader(`{"subdomain":"` + tt.subdomain + `"}`)
			rec := httptest.NewRecorder()
			h.UpdateLoginServer(rec, withTestUser(httptest.NewRequest(http.MethodPut, "/api/login-server", body), caller))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, tt.wantStatus, rec.Body)
			}

			org, err := h.queries.GetOrganization(t.Context(), o.org.ID)
			if err != nil {
				t.Fatal(err)
			}
			if renamed := org.Subdomain == tt.subdomain; renamed != (tt.wantStatus == http.StatusOK) {
				t.Errorf("subdomain = %q after status %d", org.Subdomain, rec.Code)
			}
		})
	}
}

func TestGetLoginServer(t *testing.T) {
	h, o := newRealOrgTestHandlers(t)
	owner := o.createMember(t, h, RoleOwner, "github", "alice@acme.com", true)

	get := func() loginServerResponse {
		t.Helper()
		req := withHeadscaleClientOrg(httptest.NewRequest(http.MethodGet, "/api/login-server", nil), o.client, o.org)
		rec := httptest.NewRecorder()
		h.GetLoginServer(rec, withTestUser(req, owner))
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d; body=%s", rec.Code, rec.Body)
		}
		var resp loginServerResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		return resp
	}

	if resp := get(); resp.Reason != "" || resp.Renamed || resp.LoginServer != "https://acme."+testBaseDomain {
		t.Errorf("before machines: %+v, want changeable, never renamed https://acme.%s", resp, testBaseDomain)
	}
	o.registerMachine(t, owner, "laptop")
	if resp := get(); resp.Reason == "" {
		t.Errorf("with a machine: %+v, want a reason it can't change", resp)
	}

	h, o = newRealOrgTestHandlers(t)
	owner = o.createMember(t, h, RoleOwner, "github", "alice@acme.com", true)
	if err := h.orgs.ForOrg(o.org).Rename(t.Context(), "acmeteam"); err != nil {
		t.Fatal(err)
	}
	var err error
	if o.org, err = h.queries.GetOrganization(t.Context(), o.org.ID); err != nil {
		t.Fatal(err)
	}
	// Renaming restarts the organization's headscale.
	if o.client, err = h.orgs.Ensure(t.Context(), o.org.Subdomain); err != nil {
		t.Fatal(err)
	}
	if resp := get(); resp.Reason != "" || !resp.Renamed {
		t.Errorf("after a rename: %+v, want changeable and renamed", resp)
	}
}
