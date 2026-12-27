// Package gworkspace reads the users of a Google Workspace through Google's
// Admin SDK, with the access one of its admins gave.
package gworkspace

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"golang.org/x/oauth2"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/derrors"
)

const usersScope = "https://www.googleapis.com/auth/admin.directory.user.readonly"

// maxUsers bounds how many users of one Workspace are kept in memory.
const maxUsers = 50_000

var (
	// ErrRevoked means Google no longer accepts the refresh token.
	ErrRevoked = errors.New("google access was revoked")
	// ErrForbidden means the account that gave access can't list users.
	ErrForbidden = errors.New("google account can't list users")
	// ErrNotFound means the Workspace has no such user.
	ErrNotFound = errors.New("no such google user")
	// ErrTooManyUsers means the Workspace has more users than supported.
	ErrTooManyUsers = fmt.Errorf("more than %d users", maxUsers)
)

// Client talks to Google as one OAuth client.
type Client struct {
	config *oauth2.Config
	urls   auth.GoogleURLs
	http   *http.Client
}

// New returns a client whose consent page sends admins back to redirectURL.
func New(clientID, clientSecret, redirectURL string, urls auth.GoogleURLs) *Client {
	return &Client{
		config: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  redirectURL,
			Endpoint:     oauth2.Endpoint{AuthURL: urls.Auth, TokenURL: urls.Token},
			Scopes:       []string{"openid", "email", usersScope},
		},
		urls: urls,
		http: &http.Client{Timeout: 30 * time.Second},
	}
}

// ConsentURL returns the page where an admin of the Workspace at domain
// gives access.
func (c *Client) ConsentURL(state, domain string) string {
	return c.config.AuthCodeURL(state,
		oauth2.AccessTypeOffline,
		// Google returns a refresh token only when it asks for consent.
		oauth2.SetAuthURLParam("prompt", "consent select_account"),
		oauth2.SetAuthURLParam("hd", domain))
}

// Grant is the access an account gave.
type Grant struct {
	RefreshToken string
	Email        string
	// Domain is the account's Workspace, or "" for a personal account.
	Domain string
}

// Exchange turns the code Google sent back after consent into a Grant.
func (c *Client) Exchange(ctx context.Context, code string) (_ Grant, err error) {
	defer derrors.Wrap(&err, "c.Exchange()")
	token, err := c.config.Exchange(context.WithValue(ctx, oauth2.HTTPClient, c.http), code)
	if err != nil {
		return Grant{}, err
	}
	if token.RefreshToken == "" {
		return Grant{}, errors.New("no refresh token")
	}
	idToken, _ := token.Extra("id_token").(string)
	parsed, err := jwt.ParseSigned(idToken, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return Grant{}, err
	}
	var standard jwt.Claims
	var claims struct {
		Email  string `json:"email"`
		Domain string `json:"hd"`
	}
	// It comes straight from Google over TLS, which OpenID Connect accepts
	// in place of checking the signature.
	if err := parsed.UnsafeClaimsWithoutVerification(&standard, &claims); err != nil {
		return Grant{}, err
	}
	if err := standard.Validate(jwt.Expected{AnyAudience: jwt.Audience{c.config.ClientID}, Time: time.Now()}); err != nil {
		return Grant{}, err
	}
	return Grant{RefreshToken: token.RefreshToken, Email: claims.Email, Domain: strings.ToLower(claims.Domain)}, nil
}

// User is an account in the Workspace.
type User struct {
	// ID is the ID Google's login reports for the same account.
	ID     string
	Email  string
	Name   string
	Active bool
}

// Session reads one Workspace with the access of one Grant.
type Session struct {
	client *Client
	source oauth2.TokenSource
}

// Session returns a Session using refreshToken. ctx applies to fetching
// access tokens.
func (c *Client) Session(ctx context.Context, refreshToken string) *Session {
	return &Session{
		client: c,
		source: c.config.TokenSource(context.WithValue(ctx, oauth2.HTTPClient, c.http), &oauth2.Token{RefreshToken: refreshToken}),
	}
}

type apiUser struct {
	ID           string `json:"id"`
	PrimaryEmail string `json:"primaryEmail"`
	Name         struct {
		FullName string `json:"fullName"`
	} `json:"name"`
	Suspended bool `json:"suspended"`
	Archived  bool `json:"archived"`
}

func (u apiUser) user() (User, error) {
	if u.ID == "" {
		return User{}, errors.New("user without an id")
	}
	return User{ID: u.ID, Email: u.PrimaryEmail, Name: u.Name.FullName, Active: !u.Suspended && !u.Archived}, nil
}

const userFields = "id,primaryEmail,name/fullName,suspended,archived"

// ListUsers returns the users of the Workspace, or an error if it can't read
// all pages. Google may leave out users the admin has no rights over.
func (s *Session) ListUsers(ctx context.Context) (_ []User, err error) {
	defer derrors.Wrap(&err, "s.ListUsers()")
	var users []User
	for pageToken := ""; ; {
		q := url.Values{
			"customer":   {"my_customer"},
			"maxResults": {"500"},
			"fields":     {"nextPageToken,users(" + userFields + ")"},
		}
		if pageToken != "" {
			q.Set("pageToken", pageToken)
		}
		var page struct {
			NextPageToken string    `json:"nextPageToken"`
			Users         []apiUser `json:"users"`
		}
		if err := s.get(ctx, "/admin/directory/v1/users?"+q.Encode(), &page); err != nil {
			return nil, err
		}
		for _, u := range page.Users {
			user, err := u.user()
			if err != nil {
				return nil, err
			}
			users = append(users, user)
		}
		if len(users) > maxUsers {
			return nil, ErrTooManyUsers
		}
		if page.NextPageToken == "" {
			return users, nil
		}
		if page.NextPageToken == pageToken {
			return nil, errors.New("page repeats")
		}
		pageToken = page.NextPageToken
	}
}

// GetUser returns one user. It returns ErrNotFound if they don't exist and
// ErrForbidden if the admin has no rights over them.
func (s *Session) GetUser(ctx context.Context, id string) (_ User, err error) {
	defer derrors.Wrap(&err, "s.GetUser(%q)", id)
	var u apiUser
	if err := s.get(ctx, "/admin/directory/v1/users/"+url.PathEscape(id)+"?"+url.Values{"fields": {userFields}}.Encode(), &u); err != nil {
		return User{}, err
	}
	return u.user()
}

func (s *Session) get(ctx context.Context, path string, v any) error {
	token, err := s.source.Token()
	if e, ok := errors.AsType[*oauth2.RetrieveError](err); ok && e.ErrorCode == "invalid_grant" {
		return fmt.Errorf("%w: %w", ErrRevoked, err)
	}
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.client.urls.API+path, nil)
	if err != nil {
		return err
	}
	token.SetAuthHeader(req)
	resp, err := s.client.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		// Google says here what an admin has to turn on.
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
		err := fmt.Errorf("status %s: %s", resp.Status, body)
		// Google also uses these statuses for rate limits and wrong URLs.
		switch reason := errorReason(body); {
		case resp.StatusCode == http.StatusForbidden && !strings.Contains(reason, "ateLimitExceeded") && reason != "quotaExceeded":
			return fmt.Errorf("%w: %w", ErrForbidden, err)
		case resp.StatusCode == http.StatusNotFound && reason == "notFound":
			return fmt.Errorf("%w: %w", ErrNotFound, err)
		}
		return err
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 10<<20)).Decode(v)
}

func errorReason(body []byte) string {
	var e struct {
		Error struct {
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil || len(e.Error.Errors) == 0 {
		return ""
	}
	return e.Error.Errors[0].Reason
}

// Revoke gives up the access refreshToken stands for.
func (c *Client) Revoke(ctx context.Context, refreshToken string) (err error) {
	defer derrors.Wrap(&err, "c.Revoke()")
	body := strings.NewReader(url.Values{"token": {refreshToken}}.Encode())
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.urls.Revoke, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status %s", resp.Status)
	}
	return nil
}
