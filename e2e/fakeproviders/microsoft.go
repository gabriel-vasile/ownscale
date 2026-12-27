package main

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"time"
)

type microsoftUser struct {
	// signInName is the preferred_username claim, and what e2e tests choose by.
	signInName, tenant, id, mail string
}

const (
	contosoTenant  = "11111111-1111-4111-8111-111111111111"
	fabrikamTenant = "22222222-2222-4222-8222-222222222222"
	personalTenant = "9188040d-6c67-4c5b-b112-36a304b66dad"
)

var microsoftUsers = []microsoftUser{
	{signInName: "owner@contoso.test", tenant: contosoTenant, id: "aaaaaaaa-0000-4000-8000-000000000001"},
	{signInName: "colleague@contoso.test", tenant: contosoTenant, id: "aaaaaaaa-0000-4000-8000-000000000002"},
	// These two have an address at contoso.test without belonging to it.
	{signInName: "outsider@fabrikam.test", tenant: fabrikamTenant, id: "bbbbbbbb-0000-4000-8000-000000000001", mail: "outsider@contoso.test"},
	{signInName: "personal@contoso.test", tenant: personalTenant, id: "00000000-0000-0000-0000-00000000c001"},
}

func findMicrosoftUser(signInName string) (microsoftUser, bool) {
	for _, u := range microsoftUsers {
		if u.signInName == signInName {
			return u, true
		}
	}
	return microsoftUser{}, false
}

type microsoft struct{ issuer string }

func (m microsoft) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /microsoft/common/oauth2/v2.0/authorize", func(w http.ResponseWriter, r *http.Request) {
		var names []string
		for _, u := range microsoftUsers {
			names = append(names, u.signInName)
		}
		choose(w, r, "Microsoft", names)
	})
	mux.HandleFunc("POST /microsoft/common/oauth2/v2.0/token", m.token)
}

func (m microsoft) token(w http.ResponseWriter, r *http.Request) {
	u, ok := findMicrosoftUser(r.FormValue("code"))
	if !ok {
		http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
		return
	}
	clientID, _, ok := r.BasicAuth()
	if !ok {
		clientID = r.FormValue("client_id")
	}
	name, _, _ := strings.Cut(u.signInName, "@")
	claims := map[string]any{
		"iss":                m.issuer + "/" + u.tenant + "/v2.0",
		"aud":                clientID,
		"exp":                time.Now().Add(time.Hour).Unix(),
		"tid":                u.tenant,
		"oid":                u.id,
		"name":               name,
		"preferred_username": u.signInName,
	}
	if u.mail != "" {
		claims["email"] = u.mail
	}
	writeJSON(w, map[string]any{
		"token_type":   "Bearer",
		"access_token": u.signInName,
		"expires_in":   3600,
		"id_token":     unsignedJWT(claims),
	})
}

// unsignedJWT returns claims as a JWT with a made-up signature, which
// ownscale doesn't check for tokens it fetches itself.
func unsignedJWT(claims map[string]any) string {
	payload, err := json.Marshal(claims)
	if err != nil {
		panic(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"RS256","typ":"JWT"}`)) + "." + enc(payload) + "." + enc([]byte("fake"))
}
