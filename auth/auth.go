// Package auth wires up goth-based OAuth login and the session/middleware
// plumbing used to protect handlers.
package auth

import (
	"fmt"
	"net/http"
	"slices"
	"strings"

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

const (
	UpstreamProviderName1 = "oidc1"
	UpstreamProviderName2 = "oidc2"
	GoogleProviderName    = "google"
	MicrosoftProviderName = "microsoft"
	GitHubProviderName    = "github"
)

var UpstreamProviderNames = []string{UpstreamProviderName1, UpstreamProviderName2}

func IsUpstreamOIDCProvider(name string) bool {
	return slices.Contains(UpstreamProviderNames, name)
}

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
	sess, err := s.CookieStore.New(r, "__Host-"+name)
	// Clicking on each Login with ... button and returning back
	// without finalizing the login made goth increase the size of the cookie
	// past max 4096.
	if strings.HasSuffix(r.URL.Path, "/callback") {
		clear(sess.Values)
	}
	return sess, err
}

// RegisterUpstreamOIDC enables login through a generic OIDC provider,
// registered under the goth provider name (UpstreamProviderName1 or
// UpstreamProviderName2).
func RegisterUpstreamOIDC(name, issuer, clientID, clientSecret, callbackURL string) (err error) {
	defer derrors.Wrap(&err, "auth.RegisterUpstreamOIDC(%s, %s)", name, clientID)
	discoveryURL := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	provider, err := openidConnect.New(clientID, clientSecret, callbackURL, discoveryURL, "openid", "email", "profile")
	if err != nil {
		return fmt.Errorf("build upstream OIDC provider %q: %w", issuer, err)
	}
	provider.SetName(name)

	goth.UseProviders(provider)
	return nil
}

func RegisterGoogle(clientID, clientSecret, callbackURL string) (err error) {
	defer derrors.Wrap(&err, "auth.RegisterGoogle(%s)", clientID)
	provider := google.New(clientID, clientSecret, callbackURL, "email", "profile")
	provider.SetName(GoogleProviderName)

	goth.UseProviders(provider)
	return nil
}

func RegisterMicrosoft(clientID, clientSecret, callbackURL string) (err error) {
	defer derrors.Wrap(&err, "auth.RegisterMicrosoft(%s)", clientID)
	provider := newMicrosoftProvider(clientID, clientSecret, callbackURL)
	provider.SetName(MicrosoftProviderName)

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
