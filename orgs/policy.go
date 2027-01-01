package orgs

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/juanfont/headscale/hscontrol"
	policyv2 "github.com/juanfont/headscale/hscontrol/policy/v2"
	"github.com/juanfont/headscale/hscontrol/state"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/juanfont/headscale/hscontrol/types/change"
	"github.com/rs/xid"
	"github.com/tailscale/hujson"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
	"github.com/gabriel-vasile/ownscale/hscl"
)

// policyConfigKey is where an organization's access control policy is stored
// as its admins wrote it. Its headscale gets a copy that also defines the
// directory's groups.
const policyConfigKey = "policy.hujson"

const groupPrefix = "group:"

// DirectoryGroupName returns what policies call the directory's group name.
func DirectoryGroupName(name, domain string) string {
	return groupPrefix + name + "@" + domain
}

// lockOrg takes the orgLock of organization orgID and returns its current row.
// Callers may have loaded theirs before a rename, and another organization can
// have its subdomain by now.
func (s *Service) lockOrg(ctx context.Context, orgID string) (_ sqlcgen.Organization, unlock func(), err error) {
	org, err := s.queries.GetOrganization(ctx, orgID)
	for err == nil {
		rt := s.lockSubdomain(org.Subdomain)
		locked := org.Subdomain
		org, err = s.queries.GetOrganization(ctx, orgID)
		if err == nil && org.Subdomain == locked {
			return org, rt.mu.Unlock, nil
		}
		rt.mu.Unlock()
	}
	return sqlcgen.Organization{}, nil, err
}

// Policy returns orgID's access control policy as its admins wrote it.
func (s *Service) Policy(ctx context.Context, orgID string) (_ string, err error) {
	defer derrors.Wrap(&err, "s.Policy(%q)", orgID)

	row, err := s.queries.GetOrgConfig(ctx, sqlcgen.GetOrgConfigParams{OrganizationID: orgID, Path: policyConfigKey})
	return row.Content, err
}

// SetPolicy replaces org's access control policy with source and applies it.
// It returns an *hscl.PolicyError if the policy isn't valid or fails its own
// tests. org's headscale must be running.
func (s *Service) SetPolicy(ctx context.Context, org sqlcgen.Organization, source string) (err error) {
	defer derrors.Wrap(&err, "s.SetPolicy(%q)", org.Subdomain)

	org, unlock, err := s.lockOrg(ctx, org.ID)
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.checkPolicy(ctx, org, source, true); err != nil {
		return err
	}
	return s.storePolicy(ctx, org, source)
}

// EditPolicy changes org's access control policy with edit. The policy's
// tests don't run, as they may fail for reasons other than the edit.
func (s *Service) EditPolicy(ctx context.Context, org sqlcgen.Organization, edit func(source string) (string, error)) (err error) {
	defer derrors.Wrap(&err, "s.EditPolicy(%q)", org.Subdomain)

	org, unlock, err := s.lockOrg(ctx, org.ID)
	if err != nil {
		return err
	}
	defer unlock()
	source, err := s.Policy(ctx, org.ID)
	if err != nil {
		return err
	}
	edited, err := edit(source)
	if err != nil || edited == source {
		return err
	}
	if err := s.checkPolicy(ctx, org, edited, false); err != nil {
		return err
	}
	return s.storePolicy(ctx, org, edited)
}

// CheckPolicy returns the error SetPolicy would refuse source with.
func (s *Service) CheckPolicy(ctx context.Context, org sqlcgen.Organization, source string) (err error) {
	defer derrors.Wrap(&err, "s.CheckPolicy(%q)", org.Subdomain)

	return s.checkPolicy(ctx, org, source, true)
}

func (s *Service) checkPolicy(ctx context.Context, org sqlcgen.Organization, source string, runTests bool) error {
	inst, ok := s.running(org.Subdomain)
	if !ok {
		return ErrNotRunning
	}
	p, err := parsePolicy(source)
	if err != nil {
		return &hscl.PolicyError{Reason: err.Error()}
	}
	for _, name := range p.definedGroups() {
		if runTests && strings.Contains(name, "@") {
			return &hscl.PolicyError{Reason: fmt.Sprintf("%q can't be defined here: groups with an @ come from your company's directory", name)}
		}
	}
	if !runTests {
		p.removeTests()
	}
	groups, err := s.policyGroups(ctx, org.ID)
	if err != nil {
		return err
	}
	content := p.render(groups)
	return policyError(content, inst.app.GetState().CheckPolicyIf(ctx, []byte(content), nil))
}

// storePolicy saves source as org's policy and applies it. A stored policy
// that couldn't be applied is retried by RunSleeper.
func (s *Service) storePolicy(ctx context.Context, org sqlcgen.Organization, source string) error {
	ctx = context.WithoutCancel(ctx)
	if err := s.savePolicy(ctx, org.ID, source); err != nil {
		return err
	}
	return s.syncPolicyLocked(ctx, org)
}

func (s *Service) savePolicy(ctx context.Context, orgID, source string) error {
	_, err := s.queries.UpsertOrgConfig(ctx, sqlcgen.UpsertOrgConfigParams{
		ID:             xid.New().String(),
		OrganizationID: orgID,
		Path:           policyConfigKey,
		Content:        source,
	})
	return err
}

// SyncPolicy applies the current members of org's directory groups to its
// headscale. A sleeping organization gets them when it starts, and a failure
// is logged and retried by RunSleeper.
func (s *Service) SyncPolicy(ctx context.Context, org sqlcgen.Organization) {
	ctx = context.WithoutCancel(ctx)
	current, unlock, err := s.lockOrg(ctx, org.ID)
	if errors.Is(err, sql.ErrNoRows) {
		return // deleted meanwhile
	}
	if err == nil {
		defer unlock()
		err = s.syncPolicyLocked(ctx, current)
	}
	if err != nil {
		s.logger.Error("apply access control policy", "subdomain", org.Subdomain, "error", err)
	}
}

// syncPolicyLocked applies org's policy to its headscale, if that runs.
// Callers hold the orgLock.
func (s *Service) syncPolicyLocked(ctx context.Context, org sqlcgen.Organization) error {
	inst, ok := s.running(org.Subdomain)
	if !ok {
		return nil
	}
	changes, err := s.applyPolicy(ctx, inst.app, org.ID)
	inst.policyStale.Store(err != nil)
	inst.app.Change(changes...)
	return err
}

// applyPolicy gives app the policy of orgID with the directory's groups. It
// leaves out the policy's tests: a failing one would keep somebody who left
// a group in it.
func (s *Service) applyPolicy(ctx context.Context, app *hscontrol.Headscale, orgID string) ([]change.Change, error) {
	source, err := s.Policy(ctx, orgID)
	if err != nil {
		return nil, err
	}
	p, err := parsePolicy(source)
	if err != nil {
		return nil, err
	}
	p.removeTests()
	groups, err := s.policyGroups(ctx, orgID)
	if err != nil {
		return nil, err
	}
	content := p.render(groups)
	if app.GetState().Policy().Data == content {
		return nil, nil
	}
	_, changes, err := app.GetState().UpdatePolicyTextIf(ctx, []byte(content), nil)
	return changes, policyError(content, err)
}

// launchPolicy applies the policy of orgID to its starting headscale. Policies
// from before they were stored here are taken over from headscale. Callers hold
// the orgLock.
func (s *Service) launchPolicy(ctx context.Context, app *hscontrol.Headscale, orgID string) error {
	if _, err := s.Policy(ctx, orgID); errors.Is(err, sql.ErrNoRows) {
		source := DefaultACLPolicy
		inForce, err := app.GetState().GetPolicy()
		if err == nil {
			source = inForce.Data
		} else if !errors.Is(err, types.ErrPolicyNotFound) {
			return err
		}
		if err := s.savePolicy(ctx, orgID, source); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	_, err := s.applyPolicy(ctx, app, orgID)
	return err
}

// PolicyWarnings returns what is wrong with org's stored policy since its
// directory's groups, members or machines changed.
func (s *Service) PolicyWarnings(ctx context.Context, org sqlcgen.Organization) (_ []string, err error) {
	defer derrors.Wrap(&err, "s.PolicyWarnings(%q)", org.Subdomain)

	source, err := s.Policy(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	p, err := parsePolicy(source)
	if err != nil {
		return nil, err
	}
	groups, err := s.policyGroups(ctx, org.ID)
	if err != nil {
		return nil, err
	}
	warnings := []string{}
	for _, name := range p.directoryGroups() {
		if _, ok := groups[strings.ToLower(name)]; !ok {
			warnings = append(warnings, name+" isn't a group in your directory, so it matches nobody")
		}
	}
	if p.removeTests() {
		err := s.checkPolicy(ctx, org, source, true)
		if perr, ok := errors.AsType[*hscl.PolicyError](err); ok {
			warnings = append(warnings, "the policy's tests don't pass anymore: "+perr.Reason)
		} else if err != nil && !errors.Is(err, state.ErrPolicyCheckBusy) {
			return nil, err
		}
	}
	return warnings, nil
}

// policyGroups returns the members of each of orgID's directory groups, as
// policies write them.
func (s *Service) policyGroups(ctx context.Context, orgID string) (map[string][]string, error) {
	rows, err := s.queries.ListPolicyGroupMembers(ctx, orgID)
	if err != nil {
		return nil, err
	}
	groups := map[string][]string{}
	for _, r := range rows {
		name := DirectoryGroupName(r.Name, r.Domain)
		members := groups[name]
		if r.UserID.Valid {
			// The trailing @ marks a user name in policies.
			members = append(members, s.Identifier(r.UserID.String)+"@")
		}
		groups[name] = members
	}
	return groups, nil
}

// policyError returns an *hscl.PolicyError if headscale refused the policy
// content with err, and otherwise err.
func policyError(content string, err error) error {
	if !errors.Is(err, state.ErrInvalidPolicy) {
		return err
	}
	var lines []string
	explained := policyv2.Explain([]byte(content), err)
	for _, e := range explained.Errors {
		lines = append(lines, e.Message)
	}
	for _, t := range explained.FailedTests {
		lines = append(lines, fmt.Sprintf("test %d: %s -> %s: want %s, got %s", t.Index+1, t.Src, t.Dst, t.Want, t.Got))
	}
	if len(lines) == 0 {
		lines = append(lines, err.Error())
	}
	return &hscl.PolicyError{Reason: strings.Join(lines, "\n")}
}

// policyDocument is a parsed policy, which keeps its comments.
type policyDocument struct {
	source string
	root   hujson.Value
	object *hujson.Object
	// changed is whether the document isn't source anymore.
	changed bool
}

func parsePolicy(source string) (*policyDocument, error) {
	root, err := hujson.Parse([]byte(source))
	if err != nil {
		return nil, fmt.Errorf("invalid HuJSON: %w", err)
	}
	object, ok := root.Value.(*hujson.Object)
	if !ok {
		return nil, errors.New("the policy must be an object")
	}
	return &policyDocument{source: source, root: root, object: object}, nil
}

// isPolicyKey reports whether headscale reads the key name as want, which it
// does in any case and with extra - and _.
func isPolicyKey(name hujson.Value, want string) bool {
	literal, _ := name.Value.(hujson.Literal)
	return strings.EqualFold(strings.NewReplacer("-", "", "_", "").Replace(literal.String()), want)
}

// removeTests removes the policy's tests, and reports whether it had any.
func (p *policyDocument) removeTests() bool {
	n := len(p.object.Members)
	p.object.Members = slices.DeleteFunc(p.object.Members, func(m hujson.ObjectMember) bool {
		return isPolicyKey(m.Name, "tests") || isPolicyKey(m.Name, "sshTests")
	})
	removed := len(p.object.Members) != n
	p.changed = p.changed || removed
	return removed
}

// groups returns the policy's groups section, nil if it has none.
func (p *policyDocument) groups() *hujson.Object {
	for _, m := range p.object.Members {
		if isPolicyKey(m.Name, "groups") {
			object, _ := m.Value.Value.(*hujson.Object)
			return object
		}
	}
	return nil
}

// definedGroups returns the names of the groups the policy defines itself.
func (p *policyDocument) definedGroups() []string {
	var names []string
	if groups := p.groups(); groups != nil {
		for _, m := range groups.Members {
			literal, _ := m.Name.Value.(hujson.Literal)
			names = append(names, literal.String())
		}
	}
	return names
}

// directoryGroups returns the directory's groups that the policy uses,
// spelled as it does.
func (p *policyDocument) directoryGroups() []string {
	used := map[string]bool{}
	for v := range p.root.All() {
		if literal, ok := v.Value.(hujson.Literal); ok && literal.Kind() == '"' {
			if name, ok := directoryGroup(literal.String()); ok {
				used[name] = true
			}
		}
	}
	for _, name := range p.definedGroups() {
		delete(used, name)
	}
	return slices.Sorted(maps.Keys(used))
}

// directoryGroup returns the directory group s names, without the ports
// that destinations end in.
func directoryGroup(s string) (string, bool) {
	at := strings.LastIndex(s, "@")
	if !strings.HasPrefix(s, groupPrefix) || at < 0 {
		return "", false
	}
	domain, _, _ := strings.Cut(s[at:], ":")
	return s[:at] + domain, true
}

// render returns the policy with the directory's groups it uses. Those that
// aren't in groups are empty, as headscale refuses a policy with undefined ones.
func (p *policyDocument) render(groups map[string][]string) string {
	used := p.directoryGroups()
	if len(used) > 0 {
		section := p.groups()
		if section == nil {
			section = &hujson.Object{}
			p.object.Members = append(p.object.Members, hujson.ObjectMember{
				Name:  hujson.Value{Value: hujson.String("groups")},
				Value: hujson.Value{Value: section},
			})
		}
		for _, name := range used {
			members := &hujson.Array{}
			for _, m := range groups[strings.ToLower(name)] {
				members.Elements = append(members.Elements, hujson.Value{Value: hujson.String(m)})
			}
			section.Members = append(section.Members, hujson.ObjectMember{
				Name:  hujson.Value{Value: hujson.String(name)},
				Value: hujson.Value{Value: members},
			})
		}
		p.changed = true
	}
	if !p.changed {
		return p.source
	}
	return p.root.String()
}
