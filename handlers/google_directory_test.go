package handlers

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/gworkspace"
)

// fakeGoogle stands in for Google's OAuth and Directory APIs.
type fakeGoogle struct {
	// hd and email are the account that consents.
	hd, email string
	// pages are the listing's pages of users.
	pages []string
	// users are single users by ID. Others don't exist.
	users map[string]string
	// apiStatus and apiReason fail API requests for paths ending in apiPath.
	apiPath, apiReason string
	apiStatus          int
	grantRevoked       bool
	revoked            []string
}

func (g *fakeGoogle) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fail := func(status int, reason string) {
		w.WriteHeader(status)
		_, _ = fmt.Fprintf(w, `{"error":{"errors":[{"reason":%q}]}}`, reason)
	}
	id, single := strings.CutPrefix(r.URL.Path, "/admin/directory/v1/users/")
	switch {
	case r.URL.Path == "/token" && g.grantRevoked:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
	case r.URL.Path == "/token":
		claims, _ := json.Marshal(map[string]any{"aud": "client", "email": g.email, "hd": g.hd, "exp": time.Now().Add(time.Hour).Unix()})
		enc := base64.RawURLEncoding.EncodeToString
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "access", "token_type": "Bearer", "expires_in": 3600, "refresh_token": "refresh",
			"id_token": enc([]byte(`{"alg":"RS256"}`)) + "." + enc(claims) + "." + enc([]byte("sig")),
		})
	case r.URL.Path == "/revoke":
		g.revoked = append(g.revoked, r.FormValue("token"))
	case g.apiStatus != 0 && strings.HasSuffix(r.URL.Path, g.apiPath):
		fail(g.apiStatus, g.apiReason)
	case single && g.users[id] != "":
		_, _ = w.Write([]byte(g.users[id]))
	case single:
		fail(http.StatusNotFound, "notFound")
	default:
		page, next := 0, ""
		_, _ = fmt.Sscan(r.FormValue("pageToken"), &page)
		if page+1 < len(g.pages) {
			next = fmt.Sprint(page + 1)
		}
		_, _ = fmt.Fprintf(w, `{"nextPageToken":%q,"users":[%s]}`, next, g.pages[page])
	}
}

type googleTest struct {
	*fakeGoogle
	h             *Handlers
	owner, member sqlcgen.User
}

// newGoogleTest returns an organization with auto-join for acme.com's Google
// accounts, whose directory lists both its owner and its member.
func newGoogleTest(t *testing.T) googleTest {
	t.Helper()
	h, org, _ := newOrgTestHandlers(t)
	createUser := func(id, role string, pending int64) sqlcgen.User {
		t.Helper()
		u, err := h.queries.CreateUser(t.Context(), sqlcgen.CreateUserParams{
			ID: id, OrganizationID: org.ID, Role: role, Provider: "google", ProviderUserID: id, HeadscaleUserID: "hs-" + id,
			Email: id + "@acme.com", JoinKey: "acme.com", CompanyName: "acme.com", PendingApproval: pending,
		})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	owner, member := createUser("g-owner", RoleOwner, 0), createUser("g-ana", RoleMember, 1)
	if _, err := h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
		Provider: "google", MatchValue: "acme.com", CompanyName: "acme.com", OrganizationID: owner.OrganizationID, Role: RoleMember,
	}); err != nil {
		t.Fatal(err)
	}
	g := &fakeGoogle{hd: "acme.com", email: "admin@acme.com", pages: []string{`{"id":"g-owner"}`, `{"id":"g-ana"}`}}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	h.google = gworkspace.New("client", "secret", "https://app/callback", auth.GoogleURLs{
		Auth: srv.URL + "/auth", Token: srv.URL + "/token", Revoke: srv.URL + "/revoke", API: srv.URL,
	})
	return googleTest{fakeGoogle: g, h: h, owner: owner, member: member}
}

// connect goes through Google's consent and returns the result code. edit
// changes the callback's request.
func (g googleTest) connect(t *testing.T, edit func(q url.Values)) string {
	t.Helper()
	rec := httptest.NewRecorder()
	g.h.ConnectGoogleDirectory(rec, withTestUser(httptest.NewRequest(http.MethodGet, "/", nil), g.owner))
	consent, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusSeeOther {
		t.Fatalf("ConnectGoogleDirectory = %d %s", rec.Code, rec.Body)
	}
	q := url.Values{"code": {"code"}, "state": {consent.Query().Get("state")}}
	if edit != nil {
		edit(q)
	}
	req := httptest.NewRequest(http.MethodGet, "/?"+q.Encode(), nil)
	for _, c := range rec.Result().Cookies() {
		req.AddCookie(c)
	}
	rec = httptest.NewRecorder()
	g.h.GoogleDirectoryCallback(rec, withTestUser(req, g.owner))
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || rec.Code != http.StatusSeeOther {
		t.Fatalf("GoogleDirectoryCallback = %d %s", rec.Code, rec.Body)
	}
	return loc.Query().Get("directory")
}

func (g googleTest) mustConnect(t *testing.T) {
	t.Helper()
	if got := g.connect(t, nil); got != googleConnected {
		t.Fatalf("connect = %q", got)
	}
}

func (g googleTest) sync(t *testing.T) directoryResponse {
	t.Helper()
	rec := httptest.NewRecorder()
	g.h.SyncDirectory(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/api/directory/sync", nil), g.owner))
	var res directoryResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("SyncDirectory = %d %s", rec.Code, rec.Body)
	}
	return res
}

func TestConnectGoogle(t *testing.T) {
	tests := []struct {
		name string
		// setup runs before connecting, and edit changes the callback's query.
		setup func(t *testing.T, g googleTest)
		edit  func(q url.Values)
		want  string
	}{
		{name: "admin", want: googleConnected},
		{name: "forged state", edit: func(q url.Values) { q.Set("state", "forged") }, want: googleFailed},
		{name: "no state", edit: func(q url.Values) { q.Del("state") }, want: googleFailed},
		{name: "consent refused", edit: func(q url.Values) { q.Set("error", "access_denied") }, want: googleDenied},
		{name: "another company", setup: func(_ *testing.T, g googleTest) { g.hd = "other.com" }, want: googleWrongCompany},
		{name: "personal account", setup: func(_ *testing.T, g googleTest) { g.hd = "" }, want: googleWrongCompany},
		{name: "not an admin", setup: func(_ *testing.T, g googleTest) {
			g.apiPath, g.apiStatus, g.apiReason = "/users", http.StatusForbidden, "forbidden"
		}, want: googleNoAccess},
		{name: "no users", setup: func(_ *testing.T, g googleTest) { g.pages = []string{""} }, want: googleFailed},
		{name: "SCIM connected", setup: func(t *testing.T, g googleTest) { connectDirectory(t, g.h, g.owner) }, want: googleOtherDirectory},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newGoogleTest(t)
			if tt.setup != nil {
				tt.setup(t, g)
			}
			if got := g.connect(t, tt.edit); got != tt.want {
				t.Errorf("result = %q, want %q", got, tt.want)
			}
			res := getDirectory(t, g.h, g.owner)
			if connected := res.Provider == "google"; connected != (tt.want == googleConnected) {
				t.Errorf("connected = %t", connected)
			}
			// The directory vouches for its people, so nobody has to approve them.
			if approved := getUser(t, g.h, g.member.ID).PendingApproval == 0; approved != (tt.want == googleConnected) {
				t.Errorf("member approved = %t", approved)
			}
		})
	}
}

func TestGoogleSync(t *testing.T) {
	const owner, ana = `{"id":"g-owner"}`, `{"id":"g-ana"}`
	tests := []struct {
		name          string
		change        func(g googleTest)
		wantSuspended bool
		wantError     string
	}{
		{name: "unchanged", change: func(googleTest) {}},
		{name: "suspended", change: func(g googleTest) { g.pages = []string{owner, `{"id":"g-ana","suspended":true}`} }, wantSuspended: true},
		{name: "archived", change: func(g googleTest) { g.pages = []string{owner + `,{"id":"g-ana","archived":true}`} }, wantSuspended: true},
		{name: "deleted", change: func(g googleTest) { g.pages = []string{owner} }, wantSuspended: true},
		{name: "left out but active", change: func(g googleTest) {
			g.pages, g.users = []string{owner}, map[string]string{"g-ana": ana}
		}},
		{name: "left out and out of the admin's reach", change: func(g googleTest) {
			g.pages = []string{owner}
			g.apiPath, g.apiStatus, g.apiReason = "/g-ana", http.StatusForbidden, "forbidden"
		}},
		{name: "looking up someone left out fails", change: func(g googleTest) {
			g.pages = []string{owner}
			g.apiPath, g.apiStatus = "/g-ana", http.StatusInternalServerError
		}, wantError: "couldn't be read"},
		{name: "empty", change: func(g googleTest) { g.pages = []string{""} }, wantError: "listed no users"},
		{name: "second page fails", change: func(g googleTest) { g.pages = []string{owner, "broken"} }, wantError: "couldn't be read"},
		{name: "rate limited", change: func(g googleTest) {
			g.apiPath, g.apiStatus, g.apiReason = "/users", http.StatusForbidden, "userRateLimitExceeded"
		}, wantError: "couldn't be read"},
		{name: "admin lost their rights", change: func(g googleTest) {
			g.apiPath, g.apiStatus, g.apiReason = "/users", http.StatusForbidden, "forbidden"
		}, wantError: "can't list"},
		{name: "access revoked", change: func(g googleTest) { g.grantRevoked = true }, wantError: "Connect Google again"},
		{name: "session secret changed", change: func(g googleTest) { g.h.secrets, _ = newSecretbox("new") }, wantError: "session secret changed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newGoogleTest(t)
			g.mustConnect(t)
			tt.change(g)
			res := g.sync(t)
			if !strings.Contains(res.LastError, tt.wantError) || (res.LastError == "") != (tt.wantError == "") {
				t.Errorf("last error = %q, want %q", res.LastError, tt.wantError)
			}
			if got := getUser(t, g.h, g.member.ID).Suspended != 0; got != tt.wantSuspended {
				t.Errorf("suspended = %t, want %t", got, tt.wantSuspended)
			}
		})
	}
}

func TestGoogleSyncRestores(t *testing.T) {
	g := newGoogleTest(t)
	listed := g.pages
	g.mustConnect(t)
	g.pages = []string{`{"id":"g-owner","suspended":true}`}
	if res := g.sync(t); !res.OwnerLeft || getUser(t, g.h, g.owner.ID).Suspended != 0 {
		t.Errorf("owner left = %t, want a warning and no suspension", res.OwnerLeft)
	}
	g.pages = listed
	if res := g.sync(t); res.OwnerLeft || res.Users != 2 {
		t.Errorf("directory = %+v", res)
	}
	if getUser(t, g.h, g.member.ID).Suspended != 0 {
		t.Error("the member wasn't restored")
	}
}

// TestGoogleSyncUnlistedMember: someone who left before the first listing is
// suspended, but not members from elsewhere.
func TestGoogleSyncUnlistedMember(t *testing.T) {
	g := newGoogleTest(t)
	guest, err := g.h.queries.CreateUser(t.Context(), sqlcgen.CreateUserParams{
		ID: "guest", OrganizationID: g.owner.OrganizationID, Role: RoleMember, Provider: "google", ProviderUserID: "g-guest",
		Email: "guest@gmail.com", HeadscaleUserID: "hs-guest",
	})
	if err != nil {
		t.Fatal(err)
	}
	g.pages = []string{`{"id":"g-owner"}`}
	g.mustConnect(t)
	if getUser(t, g.h, g.member.ID).Suspended == 0 {
		t.Error("the member who left isn't suspended")
	}
	if getUser(t, g.h, guest.ID).Suspended != 0 {
		t.Error("the guest is suspended")
	}
}

func TestDisconnectGoogleRevokes(t *testing.T) {
	tests := []struct {
		name       string
		disconnect func(t *testing.T, g googleTest, w http.ResponseWriter)
		want       int
	}{
		{name: "disconnect", want: 1, disconnect: func(_ *testing.T, g googleTest, w http.ResponseWriter) {
			g.h.DeleteDirectory(w, withTestUser(httptest.NewRequest(http.MethodDelete, "/", nil), g.owner))
		}},
		{name: "auto-join off", want: 1, disconnect: func(_ *testing.T, g googleTest, w http.ResponseWriter) {
			req := httptest.NewRequest(http.MethodDelete, "/", nil)
			req.SetPathValue("provider", "google")
			req.SetPathValue("key", "acme.com")
			g.h.DeleteJoinRule(w, withTestUser(req, g.owner))
		}},
		// Google revokes all of an account's access at once, the new one included.
		{name: "reconnect", want: 0, disconnect: func(t *testing.T, g googleTest, _ http.ResponseWriter) { g.mustConnect(t) }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			g := newGoogleTest(t)
			g.mustConnect(t)
			rec := httptest.NewRecorder()
			tt.disconnect(t, g, rec)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d %s", rec.Code, rec.Body)
			}
			if len(g.revoked) != tt.want || (tt.want == 1 && g.revoked[0] != "refresh") {
				t.Errorf("revoked = %q, want %d", g.revoked, tt.want)
			}
			if connected := getDirectory(t, g.h, g.owner).Connected; connected != (tt.want == 0) {
				t.Errorf("connected = %t", connected)
			}
		})
	}
}

func TestSCIMTokenRefusedWithGoogle(t *testing.T) {
	g := newGoogleTest(t)
	g.mustConnect(t)
	if _, err := g.h.queries.CreateJoinRule(t.Context(), sqlcgen.CreateJoinRuleParams{
		Provider: "oidc", MatchValue: "acme.com", CompanyName: "acme.com", OrganizationID: g.owner.OrganizationID, Role: RoleMember,
	}); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	g.h.CreateDirectoryToken(rec, withTestUser(httptest.NewRequest(http.MethodPost, "/", nil), g.owner))
	if rec.Code != http.StatusConflict {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusConflict)
	}
}
