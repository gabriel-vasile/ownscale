package orgs

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"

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

// Rename changes o's subdomain, and so its login server, to subdomain,
// and restarts its headscale. If that doesn't start, the new subdomain stays
// and the next use tries again. Rename fails with ErrHasMachines once the
// tailnet has machines, as they only know the old login server, ErrRenameLimit after MaxSubdomainChanges, ErrSubdomainTaken, or an
// *InvalidSubdomainError.
func (o *OrgService) Rename(ctx context.Context, subdomain string) (err error) {
	defer derrors.Wrap(&err, "o.Rename(%q, %q)", o.orgID, subdomain)

	s, new := o.svc, subdomain
	// A canceled request must not leave the org stopped.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*startTimeout)
	defer cancel()

	org, unlock, err := s.lockOrg(ctx, o.orgID)
	if err != nil {
		return err
	}
	defer unlock()
	old := org.Subdomain
	if new == old {
		return nil
	}
	if err := ValidateNewSubdomain(new); err != nil {
		return err
	}
	if slices.Contains(s.cfg.FixedSubdomains, new) {
		return ErrSubdomainTaken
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

	if err := s.storeSubdomain(ctx, org.ID, new); err != nil {
		return err
	}
	s.logger.Info("renamed organization", "org", old, "to", new)
	org.Subdomain = new

	if err := s.sleepLocked(ctx, org.ID); err != nil {
		return err
	}
	// Ensure would start it too, but a failure is better seen now.
	err = s.wakeLocked(ctx, org)
	if errors.Is(err, ErrAtCapacity) {
		return nil // another organization took the slot; it starts on next use
	}
	return err
}

// checkNoMachinesLocked returns ErrHasMachines unless org's headscale, started
// if asleep, has no nodes. Callers hold org's orgLock.
func (s *Service) checkNoMachinesLocked(ctx context.Context, org sqlcgen.Organization) error {
	if _, ok := s.running(org.ID); !ok {
		if err := s.wakeLocked(ctx, org); err != nil {
			return err
		}
	}
	inst, ok := s.running(org.ID)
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

// storeSubdomain changes orgID's subdomain and OIDC redirect URIs in the
// database.
func (s *Service) storeSubdomain(ctx context.Context, orgID, subdomain string) error {
	uris, err := redirectURIs(subdomain, s.cfg.BaseDomain)
	if err != nil {
		return err
	}
	txQueries, commit, rollback, err := s.queries.StartTx(ctx)
	if err != nil {
		return err
	}
	defer rollback()
	n, err := txQueries.RenameOrganization(ctx, sqlcgen.RenameOrganizationParams{
		NewSubdomain: subdomain,
		ID:           orgID,
		MaxChanges:   MaxSubdomainChanges,
	})
	if err != nil && strings.Contains(err.Error(), "organizations.subdomain") {
		return ErrSubdomainTaken
	}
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
	return commit()
}
