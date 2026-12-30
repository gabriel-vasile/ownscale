package auth

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/markbates/goth"
)

// redirectTransport sends every request to host, as Microsoft's addresses
// can't be configured.
type redirectTransport struct{ host string }

func (t redirectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.URL.Scheme, r.URL.Host = "http", t.host
	return http.DefaultTransport.RoundTrip(r)
}

func TestMicrosoftTenant(t *testing.T) {
	idToken := func(claims string) string {
		return "e30." + base64.RawURLEncoding.EncodeToString([]byte(claims)) + ".sig"
	}
	tests := []struct {
		name    string
		idToken string
		// want is empty if the login must fail.
		want string
	}{
		{name: "tenant", idToken: idToken(`{"tid":"8D2A21F0-0000-4F8E-BF98-7363C4AED4EF"}`), want: "8d2a21f0-0000-4f8e-bf98-7363c4aed4ef"},
		{name: "no tenant", idToken: idToken(`{"sub":"a"}`)},
		{name: "no ID token"},
		{name: "malformed", idToken: "a.%.c"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("POST /common/oauth2/v2.0/token", func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": "token", "token_type": "Bearer", "expires_in": 3600, "id_token": tt.idToken,
				})
			})
			mux.HandleFunc("GET /v1.0/me", func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer token" {
					w.WriteHeader(http.StatusUnauthorized)
					return
				}
				_, _ = w.Write([]byte(`{"id":"ana","userPrincipalName":"ana@acme.com"}`))
			})
			srv := httptest.NewServer(mux)
			defer srv.Close()

			p := newMicrosoftProvider("client-id", "client-secret", "https://example.com/callback")
			p.HTTPClient = &http.Client{Transport: redirectTransport{srv.Listener.Addr().String()}}
			user, err := signIn(p)
			if tt.want == "" {
				if err == nil {
					t.Errorf("signed in as %+v, want an error", user)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if user.UserID != "ana" || user.RawData[MicrosoftTenantKey] != tt.want || user.RawData["userPrincipalName"] != "ana@acme.com" {
				t.Errorf("user = %+v, want tenant %q", user, tt.want)
			}
		})
	}
}

// signIn signs in at p like gothic does.
func signIn(p goth.Provider) (goth.User, error) {
	started, err := p.BeginAuth("state")
	if err != nil {
		return goth.User{}, err
	}
	session, err := p.UnmarshalSession(started.Marshal())
	if err != nil {
		return goth.User{}, err
	}
	if _, err := session.Authorize(p, url.Values{"code": {"code"}}); err != nil {
		return goth.User{}, err
	}
	return p.FetchUser(session)
}
