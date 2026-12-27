package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

type googleUser struct {
	id, email string
	// hostedDomain is empty for personal accounts.
	hostedDomain string
}

// googleAdmin is the only account allowed to list workspace.test's users.
const googleAdmin = "llll@workspace.test"

var googleUsers = []googleUser{
	{id: "100000000000000000001", email: googleAdmin, hostedDomain: "workspace.test"},
	{id: "100000000000000000002", email: "worker@workspace.test", hostedDomain: "workspace.test"},
	{id: "100000000000000000003", email: "admin@other-workspace.test", hostedDomain: "other-workspace.test"},
}

func findGoogleUser(match func(googleUser) bool) (googleUser, bool) {
	i := slices.IndexFunc(googleUsers, match)
	if i < 0 {
		return googleUser{}, false
	}
	return googleUsers[i], true
}

// google is Google's login and Directory API. Tests change the directory
// through POST /google/control.
type google struct {
	mu sync.Mutex
	// state of people who aren't active: "suspended", "archived" or "deleted".
	state map[string]string
	// listing is "empty" or "failing" when it isn't normal.
	listing string
	// refreshTokens maps the valid ones to the account they belong to.
	refreshTokens map[string]string
	issued        int
}

func (g *google) register(mux *http.ServeMux) {
	g.state = map[string]string{}
	g.refreshTokens = map[string]string{}
	mux.HandleFunc("GET /google/authorize", func(w http.ResponseWriter, r *http.Request) {
		var emails []string
		for _, u := range googleUsers {
			emails = append(emails, u.email)
		}
		choose(w, r, "Google", emails)
	})
	mux.HandleFunc("POST /google/token", g.token)
	mux.HandleFunc("POST /google/revoke", g.revoke)
	mux.HandleFunc("GET /google/oauth2/v2/userinfo", g.userinfo)
	mux.HandleFunc("GET /google/admin/directory/v1/users", g.users)
	mux.HandleFunc("GET /google/admin/directory/v1/users/{id}", g.user)
	mux.HandleFunc("POST /google/control", g.control)
}

// control replaces the directory's state, and reports how many refresh
// tokens are still valid.
func (g *google) control(w http.ResponseWriter, r *http.Request) {
	var req struct {
		State   map[string]string `json:"state"`
		Listing string            `json:"listing"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.state, g.listing = req.State, req.Listing
	writeJSON(w, map[string]int{"refreshTokens": len(g.refreshTokens)})
}

func (g *google) token(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	email := r.FormValue("code")
	if r.FormValue("grant_type") == "refresh_token" {
		email = g.refreshTokens[r.FormValue("refresh_token")]
	}
	u, ok := findGoogleUser(func(u googleUser) bool { return u.email == email })
	if !ok {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		fmt.Fprint(w, `{"error":"invalid_grant"}`)
		return
	}
	res := map[string]any{"token_type": "Bearer", "access_token": email, "expires_in": 3600}
	if r.FormValue("grant_type") == "authorization_code" {
		clientID, _, ok := r.BasicAuth()
		if !ok {
			clientID = r.FormValue("client_id")
		}
		claims := map[string]any{"aud": clientID, "sub": u.id, "email": email, "exp": time.Now().Add(time.Hour).Unix()}
		if u.hostedDomain != "" {
			claims["hd"] = u.hostedDomain
		}
		res["id_token"] = unsignedJWT(claims)
		// Sign-ins use this endpoint too, but they never keep the token.
		if strings.Contains(r.FormValue("redirect_uri"), "/directory/") {
			g.issued++
			token := fmt.Sprintf("refresh-%d", g.issued)
			g.refreshTokens[token] = email
			res["refresh_token"] = token
		}
	}
	writeJSON(w, res)
}

func (g *google) revoke(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.refreshTokens, r.FormValue("token"))
}

func (g *google) userinfo(w http.ResponseWriter, r *http.Request) {
	u, ok := findGoogleUser(func(u googleUser) bool { return u.email == r.FormValue("access_token") })
	if !ok {
		http.Error(w, "unknown token", http.StatusUnauthorized)
		return
	}
	name, _, _ := strings.Cut(u.email, "@")
	profile := map[string]any{"id": u.id, "email": u.email, "verified_email": true, "name": name}
	if u.hostedDomain != "" {
		profile["hd"] = u.hostedDomain
	}
	writeJSON(w, profile)
}

func apiError(w http.ResponseWriter, status int, reason string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, `{"error":{"code":%d,"errors":[{"reason":%q}]}}`, status, reason)
}

// allowed answers requests the directory refuses. The caller holds g.mu.
func (g *google) allowed(w http.ResponseWriter, r *http.Request) bool {
	if r.Header.Get("Authorization") != "Bearer "+googleAdmin {
		apiError(w, http.StatusForbidden, "forbidden")
		return false
	}
	if g.listing == "failing" {
		apiError(w, http.StatusServiceUnavailable, "backendError")
		return false
	}
	return true
}

func (g *google) directoryUser(u googleUser) map[string]any {
	return map[string]any{
		"id": u.id, "primaryEmail": u.email,
		"suspended": g.state[u.email] == "suspended", "archived": g.state[u.email] == "archived",
	}
}

func (g *google) users(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.allowed(w, r) {
		return
	}
	res := map[string]any{}
	if g.listing != "empty" {
		var users []map[string]any
		for _, u := range googleUsers {
			if u.hostedDomain == "workspace.test" && g.state[u.email] != "deleted" {
				users = append(users, g.directoryUser(u))
			}
		}
		res["users"] = users
	}
	writeJSON(w, res)
}

func (g *google) user(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.allowed(w, r) {
		return
	}
	u, ok := findGoogleUser(func(u googleUser) bool { return u.id == r.PathValue("id") })
	if !ok || g.state[u.email] == "deleted" {
		apiError(w, http.StatusNotFound, "notFound")
		return
	}
	writeJSON(w, g.directoryUser(u))
}
