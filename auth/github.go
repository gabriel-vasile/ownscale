package auth

import (
	"net/http"
	"time"

	"github.com/markbates/goth"
	"github.com/markbates/goth/providers/github"
)

// GitHubURLs are the URLs of GitHub's login and API.
type GitHubURLs struct {
	Auth  string
	Token string
	// API is the base URL of GitHub's API.
	API string
}

// GitHubURLsFor returns GitHub's endpoints, or those of the stand-in at
// fakeProvidersURL if it isn't empty.
func GitHubURLsFor(fakeProvidersURL string) GitHubURLs {
	web, api := "https://github.com", "https://api.github.com"
	if fakeProvidersURL != "" {
		web, api = fakeProvidersURL+"/github", fakeProvidersURL+"/github/api"
	}
	return GitHubURLs{Auth: web + "/login/oauth/authorize", Token: web + "/login/oauth/access_token", API: api}
}

// RegisterGitHub enables GitHub login, through an OAuth app or a GitHub App.
// The user:email scope lets goth fetch the primary verified email of users who
// keep theirs private. GitHub Apps ignore it and need a permission instead.
func RegisterGitHub(clientID, clientSecret, callbackURL string, urls GitHubURLs) {
	provider := github.NewCustomisedURL(clientID, clientSecret, callbackURL,
		urls.Auth, urls.Token, urls.API+"/user", urls.API+"/user/emails", "user:email")
	provider.SetName(GitHubProviderName)
	provider.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	goth.UseProviders(provider)
}
