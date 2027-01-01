package handlers

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/funnelproxy"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// headscaleNameFromEmail returns the starting point for a headscale user's
// Name: email's local part, lowercased, with "-" for each character that
// headscale's types.ValidateUsername refuses, or "user" if too little is left.
func headscaleNameFromEmail(email string) string {
	local := email[:max(strings.LastIndex(email, "@"), 0)]
	name := strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("-._", r) {
			return r
		}
		return '-'
	}, strings.ToLower(local))
	name = strings.TrimLeftFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && (r < '0' || r > '9')
	})
	if utf8.RuneCountInString(name) < 2 {
		return "user"
	}
	return name
}

// shortID returns a short, filesystem/URL-safe fragment of id (an ownscale
// UUID) for use in a disambiguating suffix: the UUID's dashes are dropped
// and the first 8 characters are kept.
func shortID(id string) string {
	clean := strings.ReplaceAll(id, "-", "")
	if len(clean) > 8 {
		clean = clean[:8]
	}
	return clean
}

// uniqueHeadscaleName returns a headscale user Name derived from
// candidate that doesn't collide with any Name already in use by
// existing, trying candidate itself, then "<candidate>-<provider>" (so
// it's obvious in headscale's own user list which ownscale login produced
// which headscale identity -- headscale has no field of its own to record
// our auth provider), then "<candidate>-<provider>-<8 chars of userID>"
// as a last resort. The funnel's user name is always treated as taken.
func uniqueHeadscaleName(candidate, provider, userID string, existing []hscl.User) string {
	taken := map[string]bool{funnelproxy.AgentHeadscaleUserName: true}
	for _, u := range existing {
		taken[u.Name] = true
	}
	for _, name := range []string{
		candidate,
		fmt.Sprintf("%s-%s", candidate, provider),
		fmt.Sprintf("%s-%s-%s", candidate, provider, shortID(userID)),
	} {
		if name != "" && !taken[name] {
			return name
		}
	}
	// Every candidate collided (extremely unlikely): fall back to
	// something guaranteed unique.
	return fmt.Sprintf("%s-%s", candidate, userID)
}

// createHeadscaleUser creates the headscale user of the ownscale user
// about to be created with params, carrying the OIDC identity of params.ID
// so that person's tailnet logins land on it, and the email their login
// provider reported. headscale refuses an email another user has, so such
// a user, e.g. one spoofing a member's email, gets none. A user whose
// identity can't be set is deleted again.
func (h *Handlers) createHeadscaleUser(ctx context.Context, client *hscl.Client, params sqlcgen.CreateUserParams) (string, error) {
	hsUsers, err := client.ListUsers(ctx)
	if err != nil {
		return "", err
	}
	candidate := headscaleNameFromEmail(params.Email)
	hsParams := hscl.CreateUserParams{
		Name:        uniqueHeadscaleName(candidate, params.Provider, params.ID, hsUsers),
		Email:       params.Email,
		DisplayName: params.Name,
		PictureURL:  params.AvatarUrl,
	}
	created, err := client.CreateUser(ctx, hsParams)
	if errors.Is(err, hscl.ErrEmailTaken) {
		hsParams.Email = ""
		created, err = client.CreateUser(ctx, hsParams)
	}
	if err != nil {
		return "", err
	}
	if err := h.orgs.SetOIDCIdentity(ctx, params.OrganizationID, created.ID, params.ID); err != nil {
		h.deleteHeadscaleUser(ctx, client, created.ID)
		return "", err
	}
	return created.ID, nil
}

// deleteHeadscaleUser deletes the headscale user id created for an ownscale
// user that then failed to be created. A failure only leaves behind a user
// nobody can log in as.
func (h *Handlers) deleteHeadscaleUser(ctx context.Context, client *hscl.Client, id string) {
	if err := client.DeleteUserAndNodes(ctx, id); err != nil {
		h.logger.Warn("delete headscale user of a failed sign-up", "headscale_user_id", id, "error", err)
	}
}

// errMemberNotFound means a member ID doesn't belong to the organization.
var errMemberNotFound = errors.New("member not found")

// errMemberSuspended means an operation would give a suspended member access.
var errMemberSuspended = errors.New("member is suspended")

// memberHeadscaleUser returns the headscale user of the member memberID of
// org, to register devices and create keys for.
func (h *Handlers) memberHeadscaleUser(ctx context.Context, client *hscl.Client, org sqlcgen.Organization, memberID string) (hscl.User, error) {
	members, err := h.queries.ListUsersByOrganization(ctx, org.ID)
	if err != nil {
		return hscl.User{}, err
	}
	i := slices.IndexFunc(members, func(m sqlcgen.User) bool { return m.ID == memberID })
	if i < 0 {
		return hscl.User{}, errMemberNotFound
	}
	if members[i].Suspended != 0 {
		return hscl.User{}, errMemberSuspended
	}
	hsID := members[i].HeadscaleUserID
	users, err := client.ListUsers(ctx)
	if err != nil {
		return hscl.User{}, err
	}
	if j := slices.IndexFunc(users, func(u hscl.User) bool { return u.ID == hsID }); j >= 0 {
		return users[j], nil
	}
	return hscl.User{}, fmt.Errorf("headscale user %s of member %s not found", hsID, memberID)
}
