package auth

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// TestMicrosoftLogin runs a login against a server standing in for Microsoft.
func TestMicrosoftLogin(t *testing.T) {
	const tenant = "tenant-1"
	tests := []struct {
		name string
		// change edits a valid ID token's claims. iss is relative to the server.
		change  func(claims map[string]any)
		wantErr bool
	}{
		{name: "valid", change: func(map[string]any) {}},
		{name: "another app's token", change: func(c map[string]any) { c["aud"] = "other" }, wantErr: true},
		{name: "another tenant's issuer", change: func(c map[string]any) { c["iss"] = "/tenant-2/v2.0" }, wantErr: true},
		{name: "expired", change: func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, wantErr: true},
		{name: "no tenant", change: func(c map[string]any) { delete(c, "tid") }, wantErr: true},
		{name: "no object ID", change: func(c map[string]any) { delete(c, "oid") }, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := map[string]any{
				"iss": "/" + tenant + "/v2.0", "aud": "client", "tid": tenant, "oid": "object-1",
				"name": "Ann", "preferred_username": "ann@acme.com",
				"exp": time.Now().Add(time.Hour).Unix(),
			}
			tt.change(claims)

			mux := http.NewServeMux()
			srv := httptest.NewServer(mux)
			defer srv.Close()
			claims["iss"] = srv.URL + claims["iss"].(string)
			mux.HandleFunc("POST /common/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
				payload, _ := json.Marshal(claims)
				enc := base64.RawURLEncoding.EncodeToString
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "access",
					"token_type":   "Bearer",
					"id_token":     enc([]byte(`{"alg":"RS256"}`)) + "." + enc(payload) + "." + enc([]byte("sig")),
				})
			})
			p := newMicrosoftProvider("client", "secret", "https://app/callback", srv.URL)
			begun, err := p.BeginAuth("state")
			if err != nil {
				t.Fatal(err)
			}
			_, err = begun.Authorize(p, url.Values{"code": {"code"}})
			if (err != nil) != tt.wantErr {
				t.Fatalf("Authorize error = %v, want one: %v", err, tt.wantErr)
			}
			if tt.wantErr {
				return
			}
			// The session goes through a cookie between the two steps.
			session, err := p.UnmarshalSession(begun.Marshal())
			if err != nil {
				t.Fatal(err)
			}
			user, err := p.FetchUser(session)
			if err != nil {
				t.Fatalf("FetchUser: %v", err)
			}
			if user.UserID != "object-1" || user.Email != "ann@acme.com" || user.Name != "Ann" {
				t.Errorf("user = %+v", user)
			}
			if user.RawData[MicrosoftTenantKey] != tenant || user.RawData[MicrosoftSignInNameKey] != "ann@acme.com" {
				t.Errorf("RawData = %v", user.RawData)
			}
		})
	}
}
