package auth

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/markbates/goth"
	"github.com/markbates/goth/providers/microsoftonline"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/microsoft"
)

// MicrosoftPersonalTenantID is the tenant that Microsoft puts all personal
// accounts in.
const MicrosoftPersonalTenantID = "9188040d-6c67-4c5b-b112-36a304b66dad"

// MicrosoftTenantKey is the key of a Microsoft login's tenant ID in
// goth.User.RawData.
const MicrosoftTenantKey = "tid"

var microsoftObjectID = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// IsMicrosoftObjectID reports whether id, in lower case, looks like the
// object ID of a user in Entra.
func IsMicrosoftObjectID(id string) bool {
	return microsoftObjectID.MatchString(id)
}

// microsoftProvider adds the tenant to goth's Microsoft logins. Only the ID
// token has it, which goth discards.
type microsoftProvider struct {
	*microsoftonline.Provider
	config *oauth2.Config
}

func newMicrosoftProvider(clientID, clientSecret, callbackURL string) *microsoftProvider {
	return &microsoftProvider{
		Provider: microsoftonline.New(clientID, clientSecret, callbackURL),
		config: &oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  callbackURL,
			Endpoint:     microsoft.AzureADEndpoint("common"),
		},
	}
}

type microsoftSession struct {
	*microsoftonline.Session
	// tenantID isn't saved in the session cookie, which has little room left.
	tenantID string
}

// BeginAuth implements goth.Provider.
func (p *microsoftProvider) BeginAuth(state string) (goth.Session, error) {
	return wrapMicrosoftSession(p.Provider.BeginAuth(state))
}

// UnmarshalSession implements goth.Provider.
func (p *microsoftProvider) UnmarshalSession(data string) (goth.Session, error) {
	return wrapMicrosoftSession(p.Provider.UnmarshalSession(data))
}

func wrapMicrosoftSession(session goth.Session, err error) (goth.Session, error) {
	if err != nil {
		return nil, err
	}
	s, ok := session.(*microsoftonline.Session)
	if !ok {
		return nil, fmt.Errorf("unexpected session %T", session)
	}
	return &microsoftSession{Session: s}, nil
}

// FetchUser implements goth.Provider.
func (p *microsoftProvider) FetchUser(session goth.Session) (goth.User, error) {
	s, ok := session.(*microsoftSession)
	if !ok {
		return goth.User{}, fmt.Errorf("unexpected session %T", session)
	}
	if s.tenantID == "" {
		return goth.User{}, errors.New("session isn't authorized")
	}
	user, err := p.Provider.FetchUser(s.Session)
	if err != nil {
		return goth.User{}, err
	}
	user.RawData[MicrosoftTenantKey] = s.tenantID
	return user, nil
}

// Authorize implements goth.Session.
func (s *microsoftSession) Authorize(provider goth.Provider, params goth.Params) (string, error) {
	p, ok := provider.(*microsoftProvider)
	if !ok {
		return "", fmt.Errorf("unexpected provider %T", provider)
	}
	token, err := p.config.Exchange(goth.ContextForClient(p.Client()), params.Get("code"))
	if err != nil {
		return "", err
	}
	if !token.Valid() {
		return "", errors.New("invalid token received from provider")
	}
	idToken, _ := token.Extra("id_token").(string)
	tenantID, err := microsoftTenantID(idToken)
	if err != nil {
		return "", err
	}
	s.AccessToken, s.ExpiresAt, s.tenantID = token.AccessToken, token.Expiry, tenantID
	return token.AccessToken, nil
}

// microsoftTenantID returns the tenant in idToken. It doesn't check the
// signature, so idToken must come straight from Microsoft.
func microsoftTenantID(idToken string) (string, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed ID token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", fmt.Errorf("decode ID token: %w", err)
	}
	var claims struct {
		TenantID string `json:"tid"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", fmt.Errorf("decode ID token: %w", err)
	}
	if claims.TenantID == "" {
		return "", errors.New("ID token has no tenant")
	}
	return strings.ToLower(claims.TenantID), nil
}
