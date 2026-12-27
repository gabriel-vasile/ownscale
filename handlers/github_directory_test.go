package handlers

import (
	"cmp"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/markbates/goth"
	"github.com/markbates/goth/gothic"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/ghapp"
)

const testWebhookSecret = "webhook-secret"

// fakeGitHub stands in for GitHub's OAuth and API. It has the organizations
// acme (100) and widgets (200). User tokens are the account's ID.
type fakeGitHub struct {
	key *rsa.PrivateKey
	// name is what organization 100 is called.
	name string
	// installed is whether the app is installed on acme.
	installed bool
	// pages are the listing's pages of acme's member IDs.
	pages [][]int
	// unlisted are members of acme the listing leaves out.
	unlisted []int
	// memberOf are the organizations each account is an active member of.
	memberOf map[string][]int
	admins   []string
	// failPath fails requests for paths ending in it with failStatus.
	failPath   string
	failStatus int
}

func (g *fakeGitHub) signedByApp(r *http.Request) bool {
	tok, err := jwt.ParseSigned(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return false
	}
	var claims jwt.Claims
	return tok.Claims(g.key.Public(), &claims) == nil &&
		claims.ValidateWithLeeway(jwt.Expected{Issuer: "client", Time: time.Now()}, 0) == nil
}

func (g *fakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	org := func(id int) map[string]any {
		return map[string]any{"id": id, "login": map[int]string{100: g.name, 200: "widgets"}[id]}
	}
	user := func(id any) map[string]any { return map[string]any{"id": id, "login": fmt.Sprintf("user-%v", id)} }
	installation := map[string]any{"id": 7, "account": org(100)}
	account := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	path := r.URL.Path
	appOnly := path == "/app" || strings.HasSuffix(path, "/installation") || strings.HasPrefix(path, "/app/")
	switch {
	case g.failPath != "" && strings.HasSuffix(path, g.failPath):
		w.WriteHeader(g.failStatus)
	case path == "/token":
		reply(map[string]string{"access_token": r.FormValue("code"), "token_type": "bearer"})
	case appOnly && !g.signedByApp(r):
		w.WriteHeader(http.StatusUnauthorized)
	case path == "/app":
		reply(map[string]string{"html_url": "https://github.test/apps/ownscale"})
	case path == "/orgs/"+g.name+"/installation" && g.installed, path == "/app/installations/7" && g.installed:
		reply(installation)
	case path == "/app/installations/7/access_tokens" && g.installed:
		reply(map[string]string{"token": "installation"})
	case path == "/user/memberships/orgs":
		memberships := []map[string]any{}
		for _, id := range g.memberOf[account] {
			memberships = append(memberships, map[string]any{"state": "active", "role": "member", "organization": org(id)})
		}
		reply(memberships)
	case path == "/user/memberships/orgs/"+g.name && slices.Contains(g.memberOf[account], 100):
		role := "member"
		if slices.Contains(g.admins, account) {
			role = "admin"
		}
		reply(map[string]any{"state": "active", "role": role, "organization": org(100)})
	case path == "/orgs/"+g.name+"/members" && account == "installation":
		page := 1
		_, _ = fmt.Sscan(r.FormValue("page"), &page)
		if page < len(g.pages) {
			w.Header().Set("Link", `<https://api.github.test/next>; rel="next"`)
		}
		users := []map[string]any{}
		for _, id := range g.pages[page-1] {
			users = append(users, user(id))
		}
		reply(users)
	case strings.HasPrefix(path, "/user/") && !strings.HasPrefix(path, "/user/memberships/"):
		reply(user(json.Number(strings.TrimPrefix(path, "/user/"))))
	case strings.HasPrefix(path, "/orgs/"+g.name+"/memberships/user-") &&
		slices.ContainsFunc(g.unlisted, func(id int) bool { return strings.HasSuffix(path, fmt.Sprintf("/user-%d", id)) }):
		reply(map[string]any{"state": "active", "role": "member", "organization": org(100)})
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

type githubTest struct {
	*fakeGitHub
	h             *Handlers
	owner, member sqlcgen.User
}

func createGitHubUser(t *testing.T, h *Handlers, orgID, id, role string) sqlcgen.User {
	t.Helper()
	u, err := h.queries.CreateUser(t.Context(), sqlcgen.CreateUserParams{
		ID: "gh-" + id, OrganizationID: orgID, Role: role, Provider: "github", ProviderUserID: id,
		HeadscaleUserID: "hs-" + id, Email: id + "@acme.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// newGitHubTest returns an organization whose owner (1) and member (2) are in
// the GitHub organization acme.
func newGitHubTest(t *testing.T) githubTest {
	t.Helper()
	setupSessions()
	h, _ := newTestHandlers(t)
	orgID := createOwner(t, h).OrganizationID
	placeholder, err := h.queries.GetOrganizationOwner(t.Context(), orgID)
	if err != nil {
		t.Fatal(err)
	}
	if err := h.queries.UpdateUserRole(t.Context(), sqlcgen.UpdateUserRoleParams{Role: RoleAdmin, ID: placeholder.ID}); err != nil {
		t.Fatal(err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGitHub{
		key: key, name: "acme", installed: true, pages: [][]int{{1}, {2}},
		memberOf: map[string][]int{"1": {100}, "2": {100}}, admins: []string{"1"},
	}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	h.github, err = ghapp.New("client", "secret",
		pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
		"https://app/callback", auth.GitHubURLs{Auth: srv.URL + "/auth", Token: srv.URL + "/token", API: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	h.githubWebhookSecret = testWebhookSecret
	return githubTest{
		fakeGitHub: g, h: h,
		owner:  createGitHubUser(t, h, orgID, "1", RoleOwner),
		member: createGitHubUser(t, h, orgID, "2", RoleMember),
	}
}

// connect names a GitHub organization and proves who owns it as account. It
// returns the result code.
func (g githubTest) connect(t *testing.T, name, account string, edit func(q url.Values)) string {
	t.Helper()
	rec := httptest.NewRecorder()
	g.h.ConnectGitHub(rec, withTestUser(httptest.NewRequest(http.MethodGet, "/?org="+url.QueryEscape(name), nil), g.owner))
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusSeeOther {
		t.Fatalf("ConnectGitHub = %d %s", rec.Code, rec.Body)
	}
	if result := loc.Query().Get("github"); result != "" {
		return result
	}
	callback := func(handler http.HandlerFunc, q url.Values) *url.URL {
		req := httptest.NewRequest(http.MethodGet, "/?"+q.Encode(), nil)
		for _, c := range rec.Result().Cookies() {
			req.AddCookie(c)
		}
		res := httptest.NewRecorder()
		handler(res, withTestUser(req, g.owner))
		loc, err := url.Parse(res.Header().Get("Location"))
		if err != nil || res.Code != http.StatusSeeOther {
			t.Fatalf("callback = %d %s", res.Code, res.Body)
		}
		return loc
	}
	state := loc.Query().Get("state")
	if loc.Path == "/apps/ownscale/installations/new" {
		loc = callback(g.h.GitHubInstalled, url.Values{"installation_id": {"7"}, "setup_action": {"install"}})
		if result := loc.Query().Get("github"); result != "" {
			return result
		}
	}
	q := url.Values{"code": {account}, "state": {state}}
	if edit != nil {
		edit(q)
	}
	return callback(g.h.GitHubDirectoryCallback, q).Query().Get("github")
}

func (g githubTest) mustConnect(t *testing.T) {
	t.Helper()
	if got := g.connect(t, "acme", "1", nil); got != githubConnected {
		t.Fatalf("connect = %q", got)
	}
}

func (g githubTest) sync(t *testing.T) directoryResponse {
	t.Helper()
	return googleTest{h: g.h, owner: g.owner}.sync(t)
}

func (g githubTest) webhook(t *testing.T, action string, org, user int, secret string) int {
	t.Helper()
	body := fmt.Sprintf(`{"action":%q,"organization":{"id":%d},"membership":{"user":{"id":%d,"login":"x"}}}`, action, org, user)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(body))
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.Header.Set("X-GitHub-Event", "organization")
	req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	rec := httptest.NewRecorder()
	g.h.GitHubWebhook(rec, req)
	return rec.Code
}

func TestConnectGitHub(t *testing.T) {
	tests := []struct {
		name    string
		setup   func(t *testing.T, g githubTest)
		org     string
		account string
		edit    func(q url.Values)
		want    string
	}{
		{name: "owner", want: githubConnected},
		{name: "forged state", edit: func(q url.Values) { q.Set("state", "forged") }, want: githubFailed},
		{name: "refused", edit: func(q url.Values) { q.Set("error", "access_denied") }, want: githubDenied},
		{name: "not an owner of the GitHub organization", account: "2", want: githubNotOwner},
		{name: "outside the GitHub organization", account: "3", want: githubNotOwner},
		{name: "not installed", setup: func(_ *testing.T, g githubTest) { g.installed = false }, want: githubNotInstalled},
		{name: "invalid name", org: "../app", want: githubNotInstalled},
		{name: "ownscale owner outside", setup: func(_ *testing.T, g githubTest) { g.pages = [][]int{{2}} }, want: githubOwnerOutside},
		{name: "no members", setup: func(_ *testing.T, g githubTest) { g.pages = [][]int{{}} }, want: githubFailed},
		{name: "used by another organization", setup: func(t *testing.T, g githubTest) {
			if _, err := g.h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
				Provider: "github", MatchValue: "100", OrganizationID: insertOrg(t, g.h.queries, "other").ID, Role: RoleMember,
			}); err != nil {
				t.Fatal(err)
			}
		}, want: githubTaken},
		{name: "another GitHub organization connected", setup: func(t *testing.T, g githubTest) {
			if _, err := g.h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
				Provider: "github", MatchValue: "200", OrganizationID: g.owner.OrganizationID, Role: RoleMember,
			}); err != nil {
				t.Fatal(err)
			}
		}, want: githubOtherDirectory},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newGitHubTest(t)
			if tt.setup != nil {
				tt.setup(t, g)
			}
			if got := g.connect(t, cmp.Or(tt.org, "acme"), cmp.Or(tt.account, "1"), tt.edit); got != tt.want {
				t.Errorf("result = %q, want %q", got, tt.want)
			}
			if connected := getDirectory(t, g.h, g.owner).Connected; connected != (tt.want == githubConnected) {
				t.Errorf("connected = %t", connected)
			}
		})
	}
}

func TestGitHubSync(t *testing.T) {
	tests := []struct {
		name          string
		change        func(g githubTest)
		wantSuspended bool
		wantError     string
	}{
		{name: "unchanged", change: func(githubTest) {}},
		{name: "removed", change: func(g githubTest) { g.pages = [][]int{{1}} }, wantSuspended: true},
		{name: "left out but a member", change: func(g githubTest) { g.pages, g.unlisted = [][]int{{1}}, []int{2} }},
		{name: "looking up someone left out fails", change: func(g githubTest) {
			g.pages, g.failPath, g.failStatus = [][]int{{1}}, "/memberships/user-2", http.StatusBadGateway
		}, wantError: "couldn't be read"},
		{name: "empty", change: func(g githubTest) { g.pages = [][]int{{}} }, wantError: "listed no users"},
		{name: "uninstalled", change: func(g githubTest) { g.installed = false }, wantError: "no longer installed"},
		{name: "app suspended", change: func(g githubTest) {
			g.failPath, g.failStatus = "/access_tokens", http.StatusForbidden
		}, wantError: "isn't suspended there"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newGitHubTest(t)
			// They were never in the GitHub organization, so they didn't leave it.
			guest := createGitHubUser(t, g.h, g.owner.OrganizationID, "9", RoleMember)
			g.mustConnect(t)
			tt.change(g)
			res := g.sync(t)
			if !strings.Contains(res.LastError, tt.wantError) || (res.LastError == "") != (tt.wantError == "") {
				t.Errorf("last error = %q, want %q", res.LastError, tt.wantError)
			}
			if got := getUser(t, g.h, g.member.ID).Suspended != 0; got != tt.wantSuspended {
				t.Errorf("suspended = %t, want %t", got, tt.wantSuspended)
			}
			if getUser(t, g.h, guest.ID).Suspended != 0 {
				t.Error("the guest is suspended")
			}
		})
	}
}

func TestGitHubSyncFollowsRename(t *testing.T) {
	g := newGitHubTest(t)
	g.mustConnect(t)
	g.name = "acme-inc"
	if res := g.sync(t); res.ConnectedAs != "acme-inc" || res.LastError != "" {
		t.Errorf("directory = %+v", res)
	}
	rule, err := g.h.queries.GetJoinRule(t.Context(), sqlcgen.GetJoinRuleParams{Provider: "github", MatchValue: "100"})
	if err != nil || rule.CompanyName != "acme-inc" {
		t.Errorf("rule = %+v, %v", rule, err)
	}
}

func TestGitHubWebhook(t *testing.T) {
	g := newGitHubTest(t)
	g.mustConnect(t)
	steps := []struct {
		name          string
		action        string
		org, user     int
		secret        string
		wantStatus    int
		wantSuspended bool
	}{
		{name: "bad signature", action: "member_removed", org: 100, user: 2, secret: "wrong", wantStatus: http.StatusUnauthorized},
		{name: "another organization", action: "member_removed", org: 200, user: 2, secret: testWebhookSecret, wantStatus: http.StatusNoContent},
		{name: "somebody else", action: "member_removed", org: 100, user: 3, secret: testWebhookSecret, wantStatus: http.StatusNoContent},
		{name: "removed", action: "member_removed", org: 100, user: 2, secret: testWebhookSecret, wantStatus: http.StatusNoContent, wantSuspended: true},
		{name: "invited again", action: "member_invited", org: 100, user: 2, secret: testWebhookSecret, wantStatus: http.StatusNoContent, wantSuspended: true},
		{name: "back", action: "member_added", org: 100, user: 2, secret: testWebhookSecret, wantStatus: http.StatusNoContent},
	}
	for _, s := range steps {
		if got := g.webhook(t, s.action, s.org, s.user, s.secret); got != s.wantStatus {
			t.Errorf("%s: status = %d, want %d", s.name, got, s.wantStatus)
		}
		if got := getUser(t, g.h, g.member.ID).Suspended != 0; got != s.wantSuspended {
			t.Errorf("%s: suspended = %t, want %t", s.name, got, s.wantSuspended)
		}
	}
}

func TestGitHubJoin(t *testing.T) {
	tests := []struct {
		name string
		// before runs after the person was asked, and before they answer.
		before     func(t *testing.T, g githubTest)
		memberOf   []int
		wantAsked  []string
		choose     func(g githubTest, other string) string
		wantStatus int
	}{
		{name: "one organization", memberOf: []int{100}, wantAsked: []string{"acme"}, wantStatus: http.StatusCreated,
			choose: func(g githubTest, _ string) string { return g.owner.OrganizationID }},
		{name: "the second of two", memberOf: []int{100, 200}, wantAsked: []string{"acme", "widgets"}, wantStatus: http.StatusCreated,
			choose: func(_ githubTest, other string) string { return other }},
		{name: "none chosen of two", memberOf: []int{100, 200}, wantAsked: []string{"acme", "widgets"}, wantStatus: http.StatusGone,
			choose: func(githubTest, string) string { return "" }},
		{name: "one that wasn't offered", memberOf: []int{100}, wantAsked: []string{"acme"}, wantStatus: http.StatusGone,
			choose: func(_ githubTest, other string) string { return other }},
		{name: "removed meanwhile", memberOf: []int{100}, wantAsked: []string{"acme"}, wantStatus: http.StatusForbidden,
			before: func(t *testing.T, g githubTest) { g.webhook(t, "member_removed", 100, 5, testWebhookSecret) },
			choose: func(g githubTest, _ string) string { return g.owner.OrganizationID }},
		{name: "in no organization"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newGitHubTest(t)
			g.mustConnect(t)
			other := createOwner(t, g.h)
			if _, err := g.h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
				Provider: "github", MatchValue: "200", CompanyName: "widgets", OrganizationID: other.OrganizationID, Role: RoleMember,
			}); err != nil {
				t.Fatal(err)
			}
			if err := g.h.queries.SetGitHubDirectory(t.Context(), sqlcgen.SetGitHubDirectoryParams{
				OrganizationID: other.OrganizationID, InstallationID: 8, ConnectedAs: "widgets",
			}); err != nil {
				t.Fatal(err)
			}
			g.memberOf["5"] = tt.memberOf
			orig := gothic.CompleteUserAuth
			t.Cleanup(func() { gothic.CompleteUserAuth = orig })
			gothic.CompleteUserAuth = func(http.ResponseWriter, *http.Request) (goth.User, error) {
				return goth.User{Provider: "github", UserID: "5", Email: "dev@home.test", Name: "Dev", AccessToken: "5"}, nil
			}
			rec := httptest.NewRecorder()
			g.h.AuthCallback(rec, httptest.NewRequest(http.MethodGet, "/", nil))
			asked := rec.Header().Get("Location") == joinPath
			if asked != (tt.wantAsked != nil) {
				t.Fatalf("AuthCallback = %d to %q", rec.Code, rec.Header().Get("Location"))
			}
			if !asked {
				return
			}
			cookies := rec.Result().Cookies()
			call := func(handler http.HandlerFunc, body string) *httptest.ResponseRecorder {
				req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
				for _, c := range cookies {
					req.AddCookie(c)
				}
				rec := httptest.NewRecorder()
				handler(rec, req)
				return rec
			}
			var preview struct{ Organizations []pendingSignUpOrganization }
			if err := json.Unmarshal(call(g.h.GetPendingSignUp, "").Body.Bytes(), &preview); err != nil {
				t.Fatal(err)
			}
			var companies []string
			for _, o := range preview.Organizations {
				companies = append(companies, o.Company)
				if o.Approved {
					t.Errorf("%s is shown as approved", o.Company)
				}
			}
			if !slices.Equal(companies, tt.wantAsked) {
				t.Errorf("asked to join %q, want %q", companies, tt.wantAsked)
			}
			if tt.before != nil {
				tt.before(t, g)
			}

			orgID := tt.choose(g, other.OrganizationID)
			rec = call(g.h.CompletePendingSignUp, fmt.Sprintf(`{"choice":"join","organizationId":%q}`, orgID))
			if rec.Code != tt.wantStatus {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tt.wantStatus, rec.Body)
			}
			if rec.Code != http.StatusCreated {
				return
			}
			user, err := g.h.queries.GetUserByProvider(t.Context(), sqlcgen.GetUserByProviderParams{Provider: "github", ProviderUserID: "5"})
			if err != nil || user.OrganizationID != orgID || user.PendingApproval == 0 {
				t.Fatalf("user = %+v, %v, want them waiting in %s", user, err, orgID)
			}
			if orgID != g.owner.OrganizationID {
				return
			}
			// They were never in a listing, but leaving still suspends them.
			if g.sync(t); getUser(t, g.h, user.ID).Suspended == 0 {
				t.Error("they left before the first sync, and aren't suspended")
			}
			g.pages = [][]int{{1, 2, 5}}
			if g.sync(t); getUser(t, g.h, user.ID).PendingApproval == 0 {
				t.Error("GitHub approved them")
			}
		})
	}
}

func TestGitHubTransferOwnership(t *testing.T) {
	tests := []struct {
		name string
		// newOwner is the GitHub account that becomes the owner.
		newOwner string
		want     bool
	}{
		{name: "someone in the GitHub organization", newOwner: "2", want: true},
		{name: "someone outside it", newOwner: "9"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newGitHubTest(t)
			createGitHubUser(t, g.h, g.owner.OrganizationID, "9", RoleAdmin)
			g.mustConnect(t)
			rec := httptest.NewRecorder()
			g.h.TransferOwnership(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"memberId":"gh-`+tt.newOwner+`"}`)), g.owner))
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d: %s", rec.Code, rec.Body)
			}
			if got := getDirectory(t, g.h, getUser(t, g.h, "gh-"+tt.newOwner)).Connected; got != tt.want {
				t.Errorf("still connected = %t, want %t", got, tt.want)
			}
		})
	}
}

// TestGitHubDisconnect: the directory can't go without its join rule, or
// nobody would notice who leaves.
func TestGitHubDisconnect(t *testing.T) {
	g := newGitHubTest(t)
	g.mustConnect(t)
	rec := httptest.NewRecorder()
	g.h.DeleteDirectory(rec, withTestUser(httptest.NewRequest(http.MethodDelete, "/", nil), g.owner))
	if rec.Code != http.StatusBadRequest || !getDirectory(t, g.h, g.owner).Connected {
		t.Errorf("DeleteDirectory = %d %s", rec.Code, rec.Body)
	}
	req := httptest.NewRequest(http.MethodDelete, "/", nil)
	req.SetPathValue("provider", "github")
	req.SetPathValue("key", "100")
	rec = httptest.NewRecorder()
	g.h.DeleteJoinRule(rec, withTestUser(req, g.owner))
	if rec.Code != http.StatusOK || getDirectory(t, g.h, g.owner).Connected {
		t.Errorf("DeleteJoinRule = %d %s", rec.Code, rec.Body)
	}
}
