package orgs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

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

// Rename changes o's subdomain, and so its login server, to subdomain, moving
// its files and restarting its headscale under the new name. It fails with
// ErrHasMachines once the tailnet has machines, as they only know the old login
// server, ErrRenameLimit after MaxSubdomainChanges, ErrSubdomainTaken, or an
// *InvalidSubdomainError.
func (o *OrgService) Rename(ctx context.Context, subdomain string) (err error) {
	defer derrors.Wrap(&err, "o.Rename(%q, %q)", o.subdomain, subdomain)

	s, old, new := o.svc, o.subdomain, subdomain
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
		defer s.lockSubdomain(sub).mu.Unlock()
	}

	org, err := s.queries.GetOrganization(ctx, o.orgID)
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

	if err := s.forgetLocked(ctx, old); err != nil {
		return err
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
	startErr := s.wakeLocked(ctx, sub)
	if errors.Is(startErr, ErrAtCapacity) {
		startErr = nil // another organization took the slot; it starts on next use
	}
	return errors.Join(moveErr, startErr)
}

// checkNoMachinesLocked returns ErrHasMachines unless org's headscale, started
// if asleep, has no nodes. Callers hold org's orgLock.
func (s *Service) checkNoMachinesLocked(ctx context.Context, org sqlcgen.Organization) error {
	if _, ok := s.running(org.Subdomain); !ok {
		if err := s.wakeLocked(ctx, org.Subdomain); err != nil {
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
