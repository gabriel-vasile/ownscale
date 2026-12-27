package auth

import (
	"net/http"
	"net/url"
	"time"

	"github.com/markbates/goth"
	"github.com/markbates/goth/providers/google"
	"golang.org/x/oauth2"
)

// GoogleURLs are the URLs of Google's login and APIs.
type GoogleURLs struct {
	Auth   string
	Token  string
	Revoke string
	// API is the base URL of Google's APIs.
	API string
}

// GoogleEndpoints are Google's public endpoints.
var GoogleEndpoints = GoogleURLs{
	Auth:   "https://accounts.google.com/o/oauth2/v2/auth",
	Token:  "https://oauth2.googleapis.com/token",
	Revoke: "https://oauth2.googleapis.com/revoke",
	API:    "https://www.googleapis.com",
}

// GoogleURLsFor returns Google's endpoints, or those of the stand-in at
// fakeProvidersURL if it isn't empty.
func GoogleURLsFor(fakeProvidersURL string) GoogleURLs {
	if fakeProvidersURL == "" {
		return GoogleEndpoints
	}
	base := fakeProvidersURL + "/google"
	return GoogleURLs{Auth: base + "/authorize", Token: base + "/token", Revoke: base + "/revoke", API: base}
}

// RegisterGoogle enables login with Google accounts.
func RegisterGoogle(clientID, clientSecret, callbackURL string, urls GoogleURLs) {
	google.Endpoint = oauth2.Endpoint{AuthURL: urls.Auth, TokenURL: urls.Token}
	provider := google.New(clientID, clientSecret, callbackURL, "email", "profile")
	provider.SetName(GoogleProviderName)
	provider.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	if urls.API != GoogleEndpoints.API {
		// goth has no setting for the profile URL.
		provider.HTTPClient.Transport = redirectTransport{from: GoogleEndpoints.API, to: urls.API}
	}
	goth.UseProviders(provider)
}

// redirectTransport sends requests for from, a base URL without a path, to to.
type redirectTransport struct{ from, to string }

func (t redirectTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Scheme+"://"+r.URL.Host == t.from {
		u, err := url.Parse(t.to + r.URL.RequestURI())
		if err != nil {
			return nil, err
		}
		r = r.Clone(r.Context())
		r.URL, r.Host = u, u.Host
	}
	return http.DefaultTransport.RoundTrip(r)
}
