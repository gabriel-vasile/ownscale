package orgs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
)

// MaxSubdomainChanges caps how often an organization can change its
// subdomain: with on-demand TLS each new name costs a certificate.
const MaxSubdomainChanges = 3

var (
	// ErrHasMachines is returned when renaming an organization with
	// machines, which would keep using the old login server.
	ErrHasMachines = errors.New("the login server can't change once machines joined")
	// ErrRenameLimit is returned when an organization used up its
	// MaxSubdomainChanges.
	ErrRenameLimit = errors.New("the login server was already changed too many times")
	// ErrSubdomainTaken is returned when renaming to a subdomain in use.
	ErrSubdomainTaken = errors.New("this login server is taken")
)

// redirectURIs returns the OIDC redirect URIs of subdomain's headscale.
func redirectURIs(subdomain, baseDomain string) (string, error) {
	b, err := json.Marshal([]string{
		"https://" + subdomain + "." + baseDomain + "/oidc/callback",
		"https://" + subdomain + "." + baseDomain + "/admin/oidc/callback",
	})
	return string(b), err
}

// rename changes organization orgID's subdomain from old to new, moving its
// files and restarting its headscale under the new name. It refuses once
// the tailnet has machines, as they only know the old login server.
func (s *Service) rename(ctx context.Context, orgID, old, new string) (err error) {
	defer derrors.Wrap(&err, "s.rename(%q, %q)", old, new)

	if new == old {
		return nil
	}
	if err := ValidateNewSubdomain(new); err != nil {
		return err
	}
	if slices.Contains(s.cfg.FixedSubdomains, new) {
		return ErrSubdomainTaken
	}
	// A canceled request must not leave the org stopped.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*startTimeout)
	defer cancel()

	// Sorted, so two renames between the same names can't deadlock.
	locks := []string{old, new}
	slices.Sort(locks)
	for _, sub := range locks {
		s.orgLock(sub).Lock()
		defer s.orgLock(sub).Unlock()
	}

	org, err := s.queries.GetOrganization(ctx, orgID)
	if err != nil {
		return err
	}
	if org.Subdomain != old {
		return fmt.Errorf("organization's subdomain is %q", org.Subdomain)
	}
	if org.SubdomainChanges >= MaxSubdomainChanges {
		return ErrRenameLimit
	}
	free, err := s.subdomainFree(ctx, new)
	if err != nil {
		return err
	}
	if !free {
		return ErrSubdomainTaken
	}
	if err := s.checkNoMachinesLocked(ctx, org); err != nil {
		return err
	}

	if rt, ok := s.orgs.Load(old); ok {
		if err := stopLocked(ctx, rt); err != nil {
			return err
		}
		s.orgs.Delete(old)
	}
	s.startFailures.Delete(old)
	if s.onSleep != nil {
		s.onSleep(old)
	}
	if err := s.backups.Remove(ctx, DBFile(old)); err != nil {
		s.logger.Warn("remove backup of renamed organization", "org", old, "error", err)
	}

	sub := old
	moveErr := s.moveOrg(ctx, org.ID, old, new)
	if moveErr != nil {
		s.logger.Error("rename organization", "org", old, "to", new, "error", moveErr)
	} else {
		sub = new
		s.logger.Info("renamed organization", "org", old, "to", new)
	}
	// Ensure would start it too, but a failure is better seen now.
	_, hsCfg, startErr := s.loadConfig(ctx, sub)
	if startErr == nil {
		startErr = s.startLocked(ctx, org.ID, sub, hsCfg)
	}
	if startErr != nil {
		s.startFailures.Store(sub, time.Now())
	}
	return errors.Join(moveErr, startErr)
}

// checkNoMachinesLocked returns ErrHasMachines unless org's headscale, started
// if asleep, has no nodes. Callers hold org's orgLock.
func (s *Service) checkNoMachinesLocked(ctx context.Context, org sqlcgen.Organization) error {
	if _, ok := s.running(org.Subdomain); !ok {
		if !s.hasDatabase(org.Subdomain) {
			return ErrDatabaseMissing
		}
		_, hsCfg, err := s.loadConfig(ctx, org.Subdomain)
		if err != nil {
			return err
		}
		if err := s.admit(ctx, org.Subdomain); err != nil {
			return err
		}
		if err := s.startLocked(ctx, org.ID, org.Subdomain, hsCfg); err != nil {
			return err
		}
	}
	inst, ok := s.running(org.Subdomain)
	if !ok {
		return ErrNotRunning
	}
	nodes, err := inst.client.ListNodes(ctx)
	if err != nil {
		return err
	}
	if len(nodes) > 0 {
		return ErrHasMachines
	}
	return nil
}

// moveOrg renames orgID's row and data directory from old to new, or
// neither.
func (s *Service) moveOrg(ctx context.Context, orgID, old, new string) error {
	uris, err := redirectURIs(new, s.cfg.BaseDomain)
	if err != nil {
		return err
	}
	txQueries, commit, rollback, err := s.queries.StartTx(ctx)
	if err != nil {
		return err
	}
	defer rollback()
	n, err := txQueries.RenameOrganization(ctx, sqlcgen.RenameOrganizationParams{
		NewSubdomain: new,
		ID:           orgID,
		OldSubdomain: old,
		MaxChanges:   MaxSubdomainChanges,
	})
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrRenameLimit
	}
	if err := txQueries.UpdateOIDCClientRedirectURIs(ctx, sqlcgen.UpdateOIDCClientRedirectURIsParams{
		RedirectUris:   uris,
		OrganizationID: orgID,
	}); err != nil {
		return err
	}
	oldDir, newDir := filepath.Join(s.cfg.DataDir, old), filepath.Join(s.cfg.DataDir, new)
	if err := os.Rename(oldDir, newDir); err != nil {
		return err
	}
	if err := commit(); err != nil {
		return errors.Join(err, os.Rename(newDir, oldDir))
	}
	return nil
}
