// Package auth wires up goth-based OAuth login and the session/middleware
// plumbing used to protect handlers.
package auth

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gabriel-vasile/ownscale/derrors"
	"github.com/gorilla/sessions"
	"github.com/markbates/goth"
	"github.com/markbates/goth/gothic"
	"github.com/markbates/goth/providers/github"
	"github.com/markbates/goth/providers/google"
	"github.com/markbates/goth/providers/openidConnect"
)

// SessionUserKey is the session value holding the authenticated user's id.
const SessionUserKey = "user_id"

const SessionMaxAge = 30 * 24 * 60 * 60 // 30 days, in seconds

// UpstreamProviderName is the goth provider name.
// It's what appears in the browser-facing routes ("/auth/oidc", "/auth/oidc/callback")
const UpstreamProviderName = "oidc"
const GoogleProviderName = "google"
const MicrosoftProviderName = "microsoft"
const GitHubProviderName = "github"

// Setup configures gothic's cookie-backed session store, keyed by
// sessionSecret. It must be called once at startup, before any auth routes
// are served and before RegisterUpstreamOIDC.
func Setup(sessionSecret string) {
	store := sessions.NewCookieStore([]byte(sessionSecret))
	store.Options.HttpOnly = true
	store.Options.Secure = true
	store.Options.SameSite = http.SameSiteLaxMode
	store.Options.Path = "/"
	store.MaxAge(SessionMaxAge)
	gothic.Store = hostPrefixStore{store}
}

// hostPrefixStore names cookies with the __Host- prefix so sibling
// subdomains can't overwrite them with Domain=<base> cookies.
type hostPrefixStore struct {
	*sessions.CookieStore
}

func (s hostPrefixStore) Get(r *http.Request, name string) (*sessions.Session, error) {
	return s.CookieStore.Get(r, "__Host-"+name)
}

func (s hostPrefixStore) New(r *http.Request, name string) (*sessions.Session, error) {
	return s.CookieStore.New(r, "__Host-"+name)
}

// RegisterUpstreamOIDC enables login through a generic OIDC provider.
func RegisterUpstreamOIDC(issuer, clientID, clientSecret, callbackURL string) (err error) {
	defer derrors.Wrap(&err, "auth.RegisterUpstreamOIDC(%s)", clientID)
	discoveryURL := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	scopes := []string{"openid", "email", "profile"}
	// Some providers only send the groups claim when the groups scope is
	// requested, while others reject unknown scopes, so only ask for it
	// when advertised.
	supported, err := scopesSupported(discoveryURL)
	if err != nil {
		return err
	}
	if slices.Contains(supported, "groups") {
		scopes = append(scopes, "groups")
	}
	provider, err := openidConnect.New(clientID, clientSecret, callbackURL, discoveryURL, scopes...)
	if err != nil {
		return fmt.Errorf("build upstream OIDC provider %q: %w", issuer, err)
	}
	provider.SetName(UpstreamProviderName)
	provider.UserIdClaims = userIDClaims(issuer)

	goth.UseProviders(provider)
	return nil
}

// userIDClaims returns the ID token claims to identify issuer's users by, in
// order of preference. Entra ID gives each app its own sub for a user, so a
// company's directory only knows the oid.
func userIDClaims(issuer string) []string {
	if strings.HasPrefix(issuer, MicrosoftURL+"/") {
		return []string{"oid", "sub"}
	}
	return []string{"sub"}
}

// scopesSupported returns the scopes_supported of the OIDC discovery
// document at discoveryURL.
func scopesSupported(discoveryURL string) (_ []string, err error) {
	defer derrors.Wrap(&err, "scopesSupported(%q)", discoveryURL)
	client := &http.Client{Timeout: 30 * time.Second}
	resp, err := client.Get(discoveryURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("status %s", resp.Status)
	}
	var doc struct {
		ScopesSupported []string `json:"scopes_supported"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, err
	}
	return doc.ScopesSupported, nil
}

func RegisterGoogle(clientID, clientSecret, callbackURL string) (err error) {
	defer derrors.Wrap(&err, "auth.RegisterGoogle(%s)", clientID)
	provider := google.New(clientID, clientSecret, callbackURL, "email", "profile")
	provider.SetName(GoogleProviderName)

	goth.UseProviders(provider)
	return nil
}

// RegisterGitHub enables GitHub login. The user:email scope lets goth fetch
// the primary verified email of users who keep theirs private.
func RegisterGitHub(clientID, clientSecret, callbackURL string) (err error) {
	defer derrors.Wrap(&err, "auth.RegisterGitHub(%s)", clientID)
	provider := github.New(clientID, clientSecret, callbackURL, "user:email")
	provider.SetName(GitHubProviderName)

	goth.UseProviders(provider)
	return nil
}
