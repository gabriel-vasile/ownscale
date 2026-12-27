package main

import (
	"encoding/json"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
)

type githubOrg struct {
	id    int
	login string
	owner string
}

var githubOrgs = []githubOrg{
	{id: 501, login: "octo-one", owner: "mmmm"},
	{id: 502, login: "octo-two", owner: "second-owner"},
}

// githubUsers are accounts by login. Everyone but the owners is a member of
// every organization.
var githubUsers = []struct {
	id    int
	login string
}{
	{id: 9001, login: "mmmm"},
	{id: 9002, login: "second-owner"},
	{id: 9003, login: "shared-dev"},
}

// github is GitHub's login and API, and a GitHub App's install page. Access
// tokens are the account's login. Tests change it through POST
// /github/control.
type github struct {
	publicURL  string
	consoleURL string

	mu sync.Mutex
	// installed are the organizations that have the app.
	installed []string
	// removed are the logins that left each organization.
	removed map[string][]string
}

func (g *github) register(mux *http.ServeMux) {
	mux.HandleFunc("GET /github/login/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		var logins []string
		for _, u := range githubUsers {
			logins = append(logins, u.login)
		}
		choose(w, r, "GitHub", logins)
	})
	mux.HandleFunc("POST /github/login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]string{"access_token": r.FormValue("code"), "token_type": "bearer"})
	})
	mux.HandleFunc("GET /github/apps/ownscale/installations/new", g.installPage)
	mux.HandleFunc("GET /github/install", g.install)
	mux.HandleFunc("POST /github/control", g.control)

	api := func(pattern string, handle func(r *http.Request) any) {
		method, path, _ := strings.Cut(pattern, " ")
		mux.HandleFunc(method+" /github/api"+path, func(w http.ResponseWriter, r *http.Request) {
			g.mu.Lock()
			defer g.mu.Unlock()
			res := handle(r)
			if res == nil {
				http.Error(w, `{"message":"Not Found"}`, http.StatusNotFound)
				return
			}
			writeJSON(w, res)
		})
	}
	api("GET /app", func(*http.Request) any {
		return map[string]string{"html_url": g.publicURL + "/github/apps/ownscale"}
	})
	api("GET /orgs/{org}/installation", func(r *http.Request) any { return g.installation(r.PathValue("org")) })
	api("GET /app/installations/{id}", func(r *http.Request) any { return g.installation(orgByID(r.PathValue("id"))) })
	api("POST /app/installations/{id}/access_tokens", func(r *http.Request) any {
		org := orgByID(r.PathValue("id"))
		if g.installation(org) == nil {
			return nil
		}
		return map[string]string{"token": "installation-" + org}
	})
	api("GET /user", func(r *http.Request) any { return githubAccount(token(r)) })
	api("GET /user/emails", func(r *http.Request) any {
		return []map[string]any{{"email": token(r) + "@octo.test", "primary": true, "verified": true}}
	})
	api("GET /user/{id}", func(r *http.Request) any {
		for _, u := range githubUsers {
			if strconv.Itoa(u.id) == r.PathValue("id") {
				return githubAccount(u.login)
			}
		}
		return nil
	})
	api("GET /user/memberships/orgs", func(r *http.Request) any {
		memberships := []any{}
		for _, o := range githubOrgs {
			if m := g.membership(o.login, token(r)); m != nil {
				memberships = append(memberships, m)
			}
		}
		return memberships
	})
	api("GET /user/memberships/orgs/{org}", func(r *http.Request) any {
		return g.membership(r.PathValue("org"), token(r))
	})
	api("GET /orgs/{org}/memberships/{login}", func(r *http.Request) any {
		if token(r) != "installation-"+r.PathValue("org") {
			return nil
		}
		return g.membership(r.PathValue("org"), r.PathValue("login"))
	})
	api("GET /orgs/{org}/members", func(r *http.Request) any {
		if token(r) != "installation-"+r.PathValue("org") {
			return nil
		}
		members := []any{}
		for _, u := range githubUsers {
			if g.membership(r.PathValue("org"), u.login) != nil {
				members = append(members, githubAccount(u.login))
			}
		}
		return members
	})
}

func token(r *http.Request) string {
	_, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	return token
}

func orgByID(id string) string {
	for _, o := range githubOrgs {
		if strconv.Itoa(o.id) == id {
			return o.login
		}
	}
	return ""
}

func githubAccount(login string) any {
	for _, u := range githubUsers {
		if u.login == login {
			return map[string]any{"id": u.id, "login": u.login, "name": u.login}
		}
	}
	return nil
}

// membership returns login's membership of org, or nil. The caller holds g.mu.
func (g *github) membership(org, login string) any {
	i := slices.IndexFunc(githubOrgs, func(o githubOrg) bool { return o.login == org })
	if i < 0 || githubAccount(login) == nil || slices.Contains(g.removed[org], login) {
		return nil
	}
	o := githubOrgs[i]
	role := "member"
	if o.owner == login {
		role = "admin"
	} else if slices.ContainsFunc(githubOrgs, func(o githubOrg) bool { return o.owner == login }) {
		return nil
	}
	return map[string]any{
		"state": "active", "role": role,
		"organization": map[string]any{"id": o.id, "login": o.login},
	}
}

// installation returns org's installation, whose ID is the organization's, or
// nil. The caller holds g.mu.
func (g *github) installation(org string) any {
	i := slices.IndexFunc(githubOrgs, func(o githubOrg) bool { return o.login == org })
	if i < 0 || !slices.Contains(g.installed, org) {
		return nil
	}
	o := githubOrgs[i]
	return map[string]any{"id": o.id, "account": map[string]any{"id": o.id, "login": o.login}}
}

func (g *github) installPage(w http.ResponseWriter, _ *http.Request) {
	var choices []choice
	for _, o := range githubOrgs {
		choices = append(choices, choice{Label: o.login, URL: g.publicURL + "/github/install?org=" + url.QueryEscape(o.login)})
	}
	_ = chooserPage.Execute(w, map[string]any{"Provider": "GitHub App installation", "Choices": choices})
}

func (g *github) install(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.installed = append(g.installed, r.FormValue("org"))
	http.Redirect(w, r, g.consoleURL+"/api/directory/github/installed?setup_action=install", http.StatusSeeOther)
}

// control replaces who has the app and who left.
func (g *github) control(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Installed []string            `json:"installed"`
		Removed   map[string][]string `json:"removed"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.installed, g.removed = req.Installed, req.Removed
}
