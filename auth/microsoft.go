package auth

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/gabriel-vasile/ownscale/derrors"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/markbates/goth"
	"golang.org/x/oauth2"
)

// MicrosoftTenantKey is the goth.User RawData key holding the ID of the
// tenant a Microsoft account signed in from.
const MicrosoftTenantKey = "tid"

// MicrosoftSignInNameKey is the goth.User RawData key holding the name a
// Microsoft account signs in with, which looks like an email address.
const MicrosoftSignInNameKey = "preferred_username"

// MicrosoftPersonalTenant is the tenant all personal Microsoft accounts
// share.
const MicrosoftPersonalTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"

// MicrosoftURL is the base URL of Microsoft's login API.
const MicrosoftURL = "https://login.microsoftonline.com"

// RegisterMicrosoft enables login with personal and work or school
// Microsoft accounts.
func RegisterMicrosoft(clientID, clientSecret, callbackURL, baseURL string) {
	goth.UseProviders(newMicrosoftProvider(clientID, clientSecret, callbackURL, baseURL))
}

// microsoftProvider exists because goth's own drops the ID token, the only
// place Microsoft says which tenant an account belongs to.
type microsoftProvider struct {
	name    string
	baseURL string
	config  *oauth2.Config
	client  *http.Client
}

func newMicrosoftProvider(clientID, clientSecret, callbackURL, baseURL string) *microsoftProvider {
	return &microsoftProvider{
		name:    MicrosoftProviderName,
		baseURL: baseURL,
		config: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  callbackURL,
			Endpoint: oauth2.Endpoint{
				AuthURL:  baseURL + "/common/oauth2/v2.0/authorize",
				TokenURL: baseURL + "/common/oauth2/v2.0/token",
			},
			// The ID token has the oid claim only with the profile scope.
			Scopes: []string{"openid", "email", "profile"},
		},
		client: &http.Client{Timeout: 30 * time.Second},
	}
}

func (p *microsoftProvider) Name() string        { return p.name }
func (p *microsoftProvider) SetName(name string) { p.name = name }
func (p *microsoftProvider) Debug(bool)          {}

func (p *microsoftProvider) BeginAuth(state string) (goth.Session, error) {
	return &microsoftSession{AuthURL: p.config.AuthCodeURL(state)}, nil
}

func (p *microsoftProvider) UnmarshalSession(data string) (goth.Session, error) {
	s := &microsoftSession{}
	err := json.Unmarshal([]byte(data), s)
	return s, err
}

func (p *microsoftProvider) RefreshTokenAvailable() bool { return false }

func (p *microsoftProvider) RefreshToken(string) (*oauth2.Token, error) {
	return nil, errors.New("microsoft: refresh tokens aren't kept")
}

// FetchUser uses the oid claim as the account's ID because sub is different
// for each app, so a company's directory can't know it.
func (p *microsoftProvider) FetchUser(session goth.Session) (_ goth.User, err error) {
	defer derrors.Wrap(&err, "p.FetchUser()")
	s, ok := session.(*microsoftSession)
	if !ok || s.Claims.ObjectID == "" {
		return goth.User{}, errors.New("not authorized yet")
	}
	return goth.User{
		Provider: p.name,
		UserID:   s.Claims.ObjectID,
		Email:    cmp.Or(s.Claims.Email, s.Claims.SignInName),
		Name:     s.Claims.Name,
		RawData: map[string]any{
			MicrosoftTenantKey:     s.Claims.TenantID,
			MicrosoftSignInNameKey: s.Claims.SignInName,
		},
	}, nil
}

// microsoftSession is stored in a cookie, so it holds only the claims needed
// rather than the ID token.
type microsoftSession struct {
	AuthURL string
	Claims  microsoftClaims
}

func (s *microsoftSession) GetAuthURL() (string, error) {
	if s.AuthURL == "" {
		return "", errors.New(goth.NoAuthUrlErrorMessage)
	}
	return s.AuthURL, nil
}

func (s *microsoftSession) Marshal() string {
	b, _ := json.Marshal(s)
	return string(b)
}

func (s *microsoftSession) Authorize(provider goth.Provider, params goth.Params) (_ string, err error) {
	defer derrors.Wrap(&err, "s.Authorize()")
	p, ok := provider.(*microsoftProvider)
	if !ok {
		return "", fmt.Errorf("unexpected provider %T", provider)
	}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, p.client)
	token, err := p.config.Exchange(ctx, params.Get("code"))
	if err != nil {
		return "", err
	}
	idToken, _ := token.Extra("id_token").(string)
	claims, err := p.idTokenClaims(idToken)
	if err != nil {
		return "", err
	}
	s.Claims = claims
	return token.AccessToken, nil
}

type microsoftClaims struct {
	TenantID   string `json:"tid"`
	ObjectID   string `json:"oid"`
	Email      string `json:"email"`
	Name       string `json:"name"`
	SignInName string `json:"preferred_username"`
}

// idTokenClaims doesn't check the signature: the token comes straight from
// Microsoft over TLS, which OpenID Connect accepts in its place.
func (p *microsoftProvider) idTokenClaims(raw string) (_ microsoftClaims, err error) {
	defer derrors.Wrap(&err, "p.idTokenClaims()")
	token, err := jwt.ParseSigned(raw, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return microsoftClaims{}, err
	}
	var standard jwt.Claims
	var claims microsoftClaims
	if err := token.UnsafeClaimsWithoutVerification(&standard, &claims); err != nil {
		return microsoftClaims{}, err
	}
	if claims.TenantID == "" {
		return microsoftClaims{}, errors.New("no tenant ID")
	}
	if claims.ObjectID == "" {
		return microsoftClaims{}, errors.New("no object ID")
	}
	return claims, standard.Validate(jwt.Expected{
		Issuer:      p.baseURL + "/" + claims.TenantID + "/v2.0",
		AnyAudience: jwt.Audience{p.config.ClientID},
		Time:        time.Now(),
	})
}
