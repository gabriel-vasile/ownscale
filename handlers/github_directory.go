package handlers

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/ghapp"
)

// GitHubDirectoryCallbackPath is where GitHub sends people back after they
// prove they own a GitHub organization. It must be a callback URL of the app.
const GitHubDirectoryCallbackPath = "/api/directory/github/callback"

const (
	githubStateCookie = "__Host-ownscale_github_directory"
	// githubStateTTL leaves time to install the app.
	githubStateTTL = 30 * time.Minute
	// maxWebhookBody is far above the size of the events that matter here.
	maxWebhookBody = 1 << 20
)

// Outcomes of connecting GitHub, passed to the console in the URL. Must
// match GITHUB_RESULTS in frontend/src/pages/Invitations.tsx.
const (
	githubConnected      = "connected"
	githubDenied         = "denied"
	githubNotInstalled   = "not-installed"
	githubRequested      = "requested"
	githubNotOwner       = "not-owner"
	githubOwnerOutside   = "owner-outside"
	githubTaken          = "taken"
	githubOtherDirectory = "other-directory"
	githubFailed         = "failed"
)

var (
	errGitHubTaken   = errors.New("another organization uses that GitHub organization")
	errOwnerOutside  = errors.New("the owner isn't in that GitHub organization")
	githubOrgPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,99}$`)
)

func githubRule(rules []sqlcgen.OrgJoinRule) (sqlcgen.OrgJoinRule, bool) {
	i := slices.IndexFunc(rules, func(r sqlcgen.OrgJoinRule) bool { return r.Provider == auth.GitHubProviderName })
	if i < 0 {
		return sqlcgen.OrgJoinRule{}, false
	}
	return rules[i], true
}

// canConnectGitHub reports whether orgID, which has rules, can turn on
// auto-join for a GitHub organization.
func (h *Handlers) canConnectGitHub(ctx context.Context, orgID string, rules []sqlcgen.OrgJoinRule) (bool, error) {
	if _, ok := githubRule(rules); ok || h.github == nil {
		return false, nil
	}
	owner, err := h.queries.GetOrganizationOwner(ctx, orgID)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return owner.Provider == auth.GitHubProviderName, err
}

// githubCompany returns the join key of the GitHub organization user's
// organization uses, or "" if user isn't in it.
func githubCompany(ctx context.Context, q *sqlcgen.Queries, user sqlcgen.User) (string, error) {
	d, ok, err := directoryUserOf(ctx, q, user.OrganizationID, user.Provider, user.ProviderUserID)
	if err != nil || !ok || d.Active == 0 {
		return "", err
	}
	rules, err := q.ListJoinRulesByOrganization(ctx, user.OrganizationID)
	rule, _ := githubRule(rules)
	return rule.MatchValue, err
}

func setGitHubStateCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     githubStateCookie,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}

// githubState returns the state and GitHub organization ConnectGitHub saved.
func githubState(r *http.Request) (state, name string, ok bool) {
	c, err := r.Cookie(githubStateCookie)
	if err != nil {
		return "", "", false
	}
	state, name, ok = strings.Cut(c.Value, ".")
	return state, name, ok && state != "" && githubOrgPattern.MatchString(name)
}

func redirectGitHubResult(w http.ResponseWriter, r *http.Request, result string) {
	http.Redirect(w, r, "/invitations?"+url.Values{"github": {result}}.Encode(), http.StatusSeeOther)
}

// ConnectGitHub handles GET /api/directory/github/connect. Managers only. It
// sends the browser to GitHub to install the app on the organization named
// org, or straight to proving the person owns it.
func (h *Handlers) ConnectGitHub(w http.ResponseWriter, r *http.Request) {
	_, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	if h.github == nil {
		h.writeError(w, http.StatusNotFound, "this server has no GitHub App")
		return
	}
	name := r.FormValue("org")
	if !githubOrgPattern.MatchString(name) {
		redirectGitHubResult(w, r, githubNotInstalled)
		return
	}
	state := rand.Text()
	setGitHubStateCookie(w, state+"."+name, int(githubStateTTL.Seconds()))
	_, err := h.github.FindInstallation(r.Context(), name)
	next := h.github.AuthorizeURL(state)
	if errors.Is(err, ghapp.ErrNotFound) {
		next, err = h.github.InstallURL(r.Context(), state)
	}
	if err != nil {
		h.loggerFromContext(r.Context()).Error("connect github", "error", err)
		redirectGitHubResult(w, r, githubFailed)
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// GitHubInstalled handles GET /api/directory/github/installed, where GitHub
// sends people after they install the app. Managers only. Anyone can make up
// the installation in the URL, so it's ignored.
func (h *Handlers) GitHubInstalled(w http.ResponseWriter, r *http.Request) {
	_, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	state, name, ok := githubState(r)
	if h.github == nil || !ok {
		// They came from GitHub rather than from the console.
		http.Redirect(w, r, "/invitations", http.StatusSeeOther)
		return
	}
	if r.FormValue("setup_action") == "request" {
		redirectGitHubResult(w, r, githubRequested)
		return
	}
	_, err := h.github.FindInstallation(r.Context(), name)
	if errors.Is(err, ghapp.ErrNotFound) {
		redirectGitHubResult(w, r, githubNotInstalled)
		return
	}
	if err != nil {
		h.loggerFromContext(r.Context()).Error("connect github", "error", err)
		redirectGitHubResult(w, r, githubFailed)
		return
	}
	http.Redirect(w, r, h.github.AuthorizeURL(state), http.StatusSeeOther)
}

// GitHubDirectoryCallback handles GET GitHubDirectoryCallbackPath. Managers
// only. It turns on auto-join for the GitHub organization, and connects it as
// the directory.
func (h *Handlers) GitHubDirectoryCallback(w http.ResponseWriter, r *http.Request) {
	org, r, ok := h.directoryManager(w, r)
	if !ok {
		return
	}
	setGitHubStateCookie(w, "", -1)
	redirectGitHubResult(w, r, h.connectGitHub(r, org.ID))
}

func (h *Handlers) connectGitHub(r *http.Request, orgID string) (result string) {
	state, name, ok := githubState(r)
	if h.github == nil || !ok || subtle.ConstantTimeCompare([]byte(state), []byte(r.FormValue("state"))) != 1 {
		return githubFailed
	}
	if r.FormValue("error") != "" {
		return githubDenied
	}
	ctx := r.Context()
	installation, err := h.github.FindInstallation(ctx, name)
	if errors.Is(err, ghapp.ErrNotFound) {
		return githubNotInstalled
	}
	owns := false
	if err == nil {
		owns, err = h.ownsGitHub(ctx, r.FormValue("code"), installation.Organization)
	}
	if err == nil && !owns {
		return githubNotOwner
	}
	if err == nil {
		err = h.saveGitHub(ctx, orgID, installation)
	}
	switch {
	case err == nil:
		return githubConnected
	case errors.Is(err, errOwnerOutside):
		return githubOwnerOutside
	case errors.Is(err, errGitHubTaken):
		return githubTaken
	case errors.Is(err, errOtherDirectory):
		return githubOtherDirectory
	}
	h.loggerFromContext(ctx).Error("connect github", "error", err)
	return githubFailed
}

func (h *Handlers) ownsGitHub(ctx context.Context, code string, org ghapp.Organization) (bool, error) {
	token, err := h.github.Exchange(ctx, code)
	if err != nil {
		return false, err
	}
	return h.github.Owns(ctx, token, org)
}

// saveGitHub connects orgID to the GitHub organization in is installed on.
func (h *Handlers) saveGitHub(ctx context.Context, orgID string, in ghapp.Installation) error {
	unlock := h.lockDirectory(orgID)
	defer unlock()
	listing, err := h.listGitHub(ctx, orgID, in)
	if err != nil {
		return err
	}
	return h.changeDirectory(ctx, orgID, func(q *sqlcgen.Queries) error {
		if err := checkNoOtherDirectory(ctx, q, orgID, auth.GitHubProviderName); err != nil {
			return err
		}
		owner, err := q.GetOrganizationOwner(ctx, orgID)
		if err != nil {
			return err
		}
		if owner.Provider != auth.GitHubProviderName ||
			!slices.ContainsFunc(listing.people, func(p directoryPerson) bool { return p.id == owner.ProviderUserID }) {
			return errOwnerOutside
		}
		if err := claimGitHub(ctx, q, orgID, in.Organization); err != nil {
			return err
		}
		if err := q.SetGitHubDirectory(ctx, sqlcgen.SetGitHubDirectoryParams{
			OrganizationID: orgID, InstallationID: in.ID, ConnectedAs: in.Organization.Login,
		}); err != nil {
			return err
		}
		return saveListing(ctx, q, sqlcgen.DirectoryConnection{OrganizationID: orgID, InstallationID: in.ID}, listing)
	})
}

// claimGitHub makes sure orgID has the join rule of the GitHub organization.
func claimGitHub(ctx context.Context, q *sqlcgen.Queries, orgID string, org ghapp.Organization) error {
	key := strconv.FormatInt(org.ID, 10)
	existing, err := q.GetJoinRule(ctx, sqlcgen.GetJoinRuleParams{Provider: auth.GitHubProviderName, MatchValue: key})
	if err == nil && existing.OrganizationID != orgID {
		return errGitHubTaken
	}
	if err == nil {
		return renameGitHubCompany(ctx, q, org)
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	rules, err := q.ListJoinRulesByOrganization(ctx, orgID)
	if err != nil {
		return err
	}
	if _, ok := githubRule(rules); ok {
		return errOtherDirectory
	}
	_, err = q.CreateJoinRule(ctx, sqlcgen.CreateJoinRuleParams{
		Provider:       auth.GitHubProviderName,
		MatchValue:     key,
		CompanyName:    org.Login,
		OrganizationID: orgID,
		Role:           RoleMember,
	})
	return err
}

func renameGitHubCompany(ctx context.Context, q *sqlcgen.Queries, org ghapp.Organization) error {
	return q.RenameJoinRuleCompany(ctx, sqlcgen.RenameJoinRuleCompanyParams{
		CompanyName: org.Login, Provider: auth.GitHubProviderName, MatchValue: strconv.FormatInt(org.ID, 10),
	})
}

// listGitHub lists the members of the GitHub organization in is installed on.
// The list can miss someone while others join or leave, so people who were
// listed before are looked up before they count as gone. Members of orgID who
// never were in the GitHub organization aren't its leavers.
func (h *Handlers) listGitHub(ctx context.Context, orgID string, in ghapp.Installation) (directoryListing, error) {
	var l directoryListing
	session, err := h.github.Session(ctx, in)
	if err != nil {
		return l, err
	}
	members, err := session.ListMembers(ctx)
	if err != nil {
		return l, err
	}
	if len(members) == 0 {
		return l, errEmptyDirectory
	}
	listed := map[string]bool{}
	add := func(m ghapp.Member) {
		id := strconv.FormatInt(m.ID, 10)
		listed[id] = true
		l.people = append(l.people, directoryPerson{id: id, name: m.Login, active: true})
	}
	for _, m := range members {
		add(m)
	}
	known, err := h.queries.ListEveryDirectoryUser(ctx, orgID)
	if err != nil {
		return l, err
	}
	for _, u := range known {
		if u.Active == 0 || listed[u.DirectoryID] {
			continue
		}
		m, err := session.GetMember(ctx, u.DirectoryID)
		if errors.Is(err, ghapp.ErrNotFound) {
			continue
		}
		if err != nil {
			return l, err
		}
		add(m)
	}
	return l, nil
}

func (h *Handlers) syncGitHubConnection(ctx context.Context, conn sqlcgen.DirectoryConnection) error {
	rules, err := h.queries.ListJoinRulesByOrganization(ctx, conn.OrganizationID)
	if err != nil {
		return err
	}
	rule, ok := githubRule(rules)
	if !ok {
		return errDirectoryChanged
	}
	in, err := h.github.GetInstallation(ctx, conn.InstallationID)
	if err != nil {
		return err
	}
	if strconv.FormatInt(in.Organization.ID, 10) != rule.MatchValue {
		return fmt.Errorf("installation %d is on another organization", in.ID)
	}
	listing, err := h.listGitHub(ctx, conn.OrganizationID, in)
	if err != nil {
		return err
	}
	return h.changeDirectory(ctx, conn.OrganizationID, func(q *sqlcgen.Queries) error {
		if err := saveListing(ctx, q, conn, listing); err != nil {
			return err
		}
		if in.Organization.Login == conn.ConnectedAs {
			return nil
		}
		if err := q.SetGitHubDirectory(ctx, sqlcgen.SetGitHubDirectoryParams{
			OrganizationID: conn.OrganizationID, InstallationID: in.ID, ConnectedAs: in.Organization.Login,
		}); err != nil {
			return err
		}
		return renameGitHubCompany(ctx, q, in.Organization)
	})
}

// githubEvent is the part of GitHub's organization events used here.
type githubEvent struct {
	Action       string             `json:"action"`
	Organization ghapp.Organization `json:"organization"`
	Membership   struct {
		User ghapp.Member `json:"user"`
	} `json:"membership"`
}

// GitHubWebhook handles POST /api/directory/github/webhook, with which GitHub
// reports people joining and leaving its organizations. GitHub doesn't
// resend failed events; the hourly sync makes up for them.
func (h *Handlers) GitHubWebhook(w http.ResponseWriter, r *http.Request) {
	if h.github == nil {
		h.writeError(w, http.StatusNotFound, "this server has no GitHub App")
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxWebhookBody))
	if err != nil {
		h.writeError(w, http.StatusRequestEntityTooLarge, "event too large")
		return
	}
	mac := hmac.New(sha256.New, []byte(h.githubWebhookSecret))
	mac.Write(body)
	want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(want), []byte(r.Header.Get("X-Hub-Signature-256"))) {
		h.writeError(w, http.StatusUnauthorized, "bad signature")
		return
	}
	if r.Header.Get("X-GitHub-Event") != "organization" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var event githubEvent
	if err := json.Unmarshal(body, &event); err != nil {
		h.writeError(w, http.StatusBadRequest, "event isn't JSON")
		return
	}
	// GitHub hangs up after 10 seconds, and a sync may take longer.
	if err := h.applyGitHubEvent(context.WithoutCancel(r.Context()), event); err != nil {
		h.serverError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handlers) applyGitHubEvent(ctx context.Context, event githubEvent) error {
	active := event.Action == "member_added"
	if (!active && event.Action != "member_removed") || event.Membership.User.ID == 0 {
		return nil
	}
	rule, err := h.queries.GetJoinRule(ctx, sqlcgen.GetJoinRuleParams{
		Provider: auth.GitHubProviderName, MatchValue: strconv.FormatInt(event.Organization.ID, 10),
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	unlock := h.lockDirectory(rule.OrganizationID)
	defer unlock()
	return h.changeDirectory(ctx, rule.OrganizationID, func(q *sqlcgen.Queries) error {
		conn, err := q.GetDirectoryConnection(ctx, rule.OrganizationID)
		if errors.Is(err, sql.ErrNoRows) || (err == nil && conn.Provider != auth.GitHubProviderName) {
			return nil
		}
		if err != nil {
			return err
		}
		user := event.Membership.User
		return saveDirectoryPerson(ctx, q, rule.OrganizationID, directoryPerson{
			id: strconv.FormatInt(user.ID, 10), name: user.Login, active: active,
		}, !active)
	})
}
