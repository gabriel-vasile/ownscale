// Package ghapp reads the members of GitHub organizations as a GitHub App.
package ghapp

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/derrors"
)

// maxMembers bounds how many members of one organization are kept in memory.
const maxMembers = 50_000

var (
	// ErrNotFound means GitHub has no such thing, or hides it.
	ErrNotFound = errors.New("not found on github")
	// ErrForbidden means the app or the account isn't allowed to read it.
	ErrForbidden = errors.New("github refused access")
	// ErrTooManyMembers means the organization has more members than supported.
	ErrTooManyMembers = fmt.Errorf("more than %d members", maxMembers)
)

// Client talks to GitHub as one GitHub App.
type Client struct {
	config *oauth2.Config
	signer jose.Signer
	urls   auth.GitHubURLs
	http   *http.Client
}

// New returns a client for the app with clientID. privateKey is the PEM file
// GitHub generated for it. Accounts that authorize the app are sent back to
// redirectURL.
func New(clientID, clientSecret string, privateKey []byte, redirectURL string, urls auth.GitHubURLs) (_ *Client, err error) {
	defer derrors.Wrap(&err, "ghapp.New(%q)", clientID)
	key, err := parseKey(privateKey)
	if err != nil {
		return nil, err
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT"))
	if err != nil {
		return nil, err
	}
	return &Client{
		config: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Endpoint:     oauth2.Endpoint{AuthURL: urls.Auth, TokenURL: urls.Token},
		},
		signer: signer,
		urls:   urls,
		http:   &http.Client{Timeout: 30 * time.Second},
	}, nil
}

func parseKey(raw []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, errors.New("private key isn't PEM")
	}
	if key, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
		return key, nil
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	rsaKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("private key is %T, not RSA", key)
	}
	return rsaKey, nil
}

// AuthorizeURL returns the page where an account proves who it is.
func (c *Client) AuthorizeURL(state string) string {
	return c.config.AuthCodeURL(state, oauth2.SetAuthURLParam("prompt", "select_account"))
}

// Exchange turns the code GitHub sent back into the account's access token.
func (c *Client) Exchange(ctx context.Context, code string) (_ string, err error) {
	defer derrors.Wrap(&err, "c.Exchange()")
	token, err := c.config.Exchange(context.WithValue(ctx, oauth2.HTTPClient, c.http), code)
	if err != nil {
		return "", err
	}
	return token.AccessToken, nil
}

// InstallURL returns the page where an organization's owner installs the app.
func (c *Client) InstallURL(ctx context.Context, state string) (_ string, err error) {
	defer derrors.Wrap(&err, "c.InstallURL()")
	var app struct {
		HTMLURL string `json:"html_url"`
	}
	if err := c.asApp(ctx, http.MethodGet, "/app", nil, &app); err != nil {
		return "", err
	}
	if app.HTMLURL == "" {
		return "", errors.New("app without a page")
	}
	return app.HTMLURL + "/installations/new?" + url.Values{"state": {state}}.Encode(), nil
}

// Organization is a GitHub organization. Its ID stays the same when it's
// renamed.
type Organization struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// Installation is the app's installation on an organization.
type Installation struct {
	ID           int64        `json:"id"`
	Organization Organization `json:"account"`
}

// FindInstallation returns the app's installation on the organization named
// org, or ErrNotFound.
func (c *Client) FindInstallation(ctx context.Context, org string) (in Installation, err error) {
	defer derrors.Wrap(&err, "c.FindInstallation(%q)", org)
	err = c.asApp(ctx, http.MethodGet, "/orgs/"+url.PathEscape(org)+"/installation", nil, &in)
	return in, err
}

// GetInstallation returns the installation with id, or ErrNotFound if the
// app was uninstalled.
func (c *Client) GetInstallation(ctx context.Context, id int64) (in Installation, err error) {
	defer derrors.Wrap(&err, "c.GetInstallation(%d)", id)
	err = c.asApp(ctx, http.MethodGet, "/app/installations/"+strconv.FormatInt(id, 10), nil, &in)
	return in, err
}

type membership struct {
	State        string       `json:"state"`
	Role         string       `json:"role"`
	Organization Organization `json:"organization"`
}

const stateActive = "active"

// Organizations returns the organizations using the app that userToken's
// account is a member of.
func (c *Client) Organizations(ctx context.Context, userToken string) (_ []Organization, err error) {
	defer derrors.Wrap(&err, "c.Organizations()")
	var orgs []Organization
	err = c.pages(ctx, "/user/memberships/orgs?state=active", userToken, func(body []byte) error {
		var page []membership
		if err := json.Unmarshal(body, &page); err != nil {
			return err
		}
		for _, m := range page {
			if m.State == stateActive && m.Organization.ID != 0 {
				orgs = append(orgs, m.Organization)
			}
		}
		return nil
	})
	return orgs, err
}

// Owns reports whether userToken's account is an owner of org.
func (c *Client) Owns(ctx context.Context, userToken string, org Organization) (_ bool, err error) {
	defer derrors.Wrap(&err, "c.Owns(%q)", org.Login)
	var m membership
	err = c.do(ctx, http.MethodGet, "/user/memberships/orgs/"+url.PathEscape(org.Login), userToken, nil, &m)
	if errors.Is(err, ErrNotFound) || errors.Is(err, ErrForbidden) {
		return false, nil
	}
	return m.State == stateActive && m.Role == "admin" && m.Organization.ID == org.ID, err
}

// Member is an account that belongs to an organization.
type Member struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
}

// Session reads one organization through the app's installation there.
type Session struct {
	client *Client
	token  string
	org    string
}

// Session returns a Session for in.
func (c *Client) Session(ctx context.Context, in Installation) (_ *Session, err error) {
	defer derrors.Wrap(&err, "c.Session(%d)", in.ID)
	var res struct {
		Token string `json:"token"`
	}
	body := strings.NewReader(`{"permissions":{"members":"read"}}`)
	if err := c.asApp(ctx, http.MethodPost, "/app/installations/"+strconv.FormatInt(in.ID, 10)+"/access_tokens", body, &res); err != nil {
		return nil, err
	}
	if res.Token == "" {
		return nil, errors.New("no installation token")
	}
	return &Session{client: c, token: res.Token, org: in.Organization.Login}, nil
}

// ListMembers returns the organization's members, or an error if it can't
// read all pages.
func (s *Session) ListMembers(ctx context.Context) (_ []Member, err error) {
	defer derrors.Wrap(&err, "s.ListMembers()")
	var members []Member
	err = s.client.pages(ctx, "/orgs/"+url.PathEscape(s.org)+"/members?filter=all", s.token, func(body []byte) error {
		var page []Member
		if err := json.Unmarshal(body, &page); err != nil {
			return err
		}
		for _, m := range page {
			if m.ID == 0 {
				return errors.New("member without an id")
			}
		}
		if members = append(members, page...); len(members) > maxMembers {
			return ErrTooManyMembers
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return members, nil
}

// GetMember returns the member with id. It returns ErrNotFound if there is
// no such account or it doesn't belong to the organization.
func (s *Session) GetMember(ctx context.Context, id string) (_ Member, err error) {
	defer derrors.Wrap(&err, "s.GetMember(%q)", id)
	var m Member
	if err := s.client.do(ctx, http.MethodGet, "/user/"+url.PathEscape(id), s.token, nil, &m); err != nil {
		return Member{}, err
	}
	if strconv.FormatInt(m.ID, 10) != id {
		return Member{}, fmt.Errorf("got account %d", m.ID)
	}
	var ms membership
	if err := s.client.do(ctx, http.MethodGet, "/orgs/"+url.PathEscape(s.org)+"/memberships/"+url.PathEscape(m.Login), s.token, nil, &ms); err != nil {
		return Member{}, err
	}
	if ms.State != stateActive {
		return Member{}, fmt.Errorf("%w: membership is %q", ErrNotFound, ms.State)
	}
	return m, nil
}

// asApp makes a request as the app itself rather than one installation.
func (c *Client) asApp(ctx context.Context, method, path string, body io.Reader, v any) error {
	now := time.Now()
	token, err := jwt.Signed(c.signer).Claims(jwt.Claims{
		Issuer: c.config.ClientID,
		// GitHub allows at most 10 minutes, and recommends the minute's
		// slack for clocks that differ.
		IssuedAt: jwt.NewNumericDate(now.Add(-time.Minute)),
		Expiry:   jwt.NewNumericDate(now.Add(5 * time.Minute)),
	}).Serialize()
	if err != nil {
		return err
	}
	return c.do(ctx, method, path, token, body, v)
}

func (c *Client) do(ctx context.Context, method, path, token string, body io.Reader, v any) error {
	raw, _, err := c.request(ctx, method, path, token, body)
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, v)
}

// pages calls add with every page of the list at path, which has a query.
func (c *Client) pages(ctx context.Context, path, token string, add func(body []byte) error) error {
	for page := 1; ; page++ {
		body, header, err := c.request(ctx, http.MethodGet, fmt.Sprintf("%s&per_page=100&page=%d", path, page), token, nil)
		if err != nil {
			return err
		}
		if err := add(body); err != nil {
			return err
		}
		if !strings.Contains(header.Get("Link"), `rel="next"`) {
			return nil
		}
	}
}

func (c *Client) request(ctx context.Context, method, path, token string, body io.Reader) ([]byte, http.Header, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.urls.API+path, body)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 10<<20))
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode/100 == 2 {
		return raw, resp.Header, nil
	}
	err = fmt.Errorf("status %s: %.500s", resp.Status, raw)
	// GitHub also answers 403 when it's rate limiting.
	limited := resp.Header.Get("Retry-After") != "" || resp.Header.Get("X-RateLimit-Remaining") == "0"
	switch {
	case resp.StatusCode == http.StatusNotFound:
		err = fmt.Errorf("%w: %w", ErrNotFound, err)
	case resp.StatusCode == http.StatusForbidden && !limited:
		err = fmt.Errorf("%w: %w", ErrForbidden, err)
	}
	return nil, nil, err
}
