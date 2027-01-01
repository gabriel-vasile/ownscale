package orgs

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/hscl/hstest"
)

func TestValidateNewSubdomain(t *testing.T) {
	tests := []struct {
		sub     string
		wantErr bool
	}{
		{sub: "acme", wantErr: false},
		{sub: "gmail", wantErr: false},
		{sub: "index", wantErr: false},
		{sub: "team42", wantErr: false},
		{sub: "abc", wantErr: true},
		{sub: "abcdefghijklmnopqrstu", wantErr: true},
		{sub: "Acme", wantErr: true},
		{sub: "ac-me", wantErr: true},
		{sub: "console", wantErr: true},
		{sub: "netabc123", wantErr: true},
		{sub: "myconsole", wantErr: true},
		{sub: "c0ns0le", wantErr: true},
		{sub: "adrnin", wantErr: true},
		{sub: "l0gin", wantErr: true},
		{sub: "1ogin", wantErr: true},
		{sub: "s1gnin", wantErr: true},
		{sub: "acmeownscale", wantErr: true},
		{sub: "apiacme", wantErr: true},
		{sub: "authacme", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.sub, func(t *testing.T) {
			err := ValidateNewSubdomain(tt.sub)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateNewSubdomain(%q) = %v, want error: %v", tt.sub, err, tt.wantErr)
			}
			if _, ok := errors.AsType[*InvalidSubdomainError](err); err != nil && !ok {
				t.Errorf("error %v isn't an *InvalidSubdomainError", err)
			}
		})
	}
}

func TestRename(t *testing.T) {
	svc := newRealService(t)
	org := createStarted(t, svc, "acme")
	createStarted(t, svc, "taken")
	ctx := t.Context()

	for _, sub := range []string{"taken", "c0nsole"} {
		if err := svc.ForOrg(org).Rename(ctx, sub); err == nil {
			t.Errorf("Rename(%q) succeeded, want error", sub)
		}
	}

	if err := svc.ForOrg(org).Rename(ctx, "acmeteam"); err != nil {
		t.Fatalf("Rename: %v", err)
	}
	t.Cleanup(func() {
		if inst, ok := svc.running(idOf(t, svc, "acmeteam")); ok {
			inst.cancel()
			<-inst.exited
		}
	})
	if _, err := svc.Ensure(ctx, idOf(t, svc, "acme")); !errors.Is(err, ErrUnknownOrg) {
		t.Errorf("Ensure(old) = %v, want ErrUnknownOrg", err)
	}
	if _, err := svc.Ensure(ctx, idOf(t, svc, "acmeteam")); err != nil {
		t.Errorf("Ensure(new): %v", err)
	}
	if svc.hasFiles("acme") || !svc.hasDatabase(orgOf(t, svc, "acmeteam")) {
		t.Error("data directory wasn't moved to the new subdomain")
	}
	client, err := svc.queries.GetOIDCClientByOrganizationID(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(client.RedirectUris, "https://acmeteam.example.com/oidc/callback") || strings.Contains(client.RedirectUris, "//acme.") {
		t.Errorf("redirect URIs = %s, want the new subdomain's", client.RedirectUris)
	}
	org, err = svc.queries.GetOrganization(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if org.Subdomain != "acmeteam" || org.SubdomainChanges != 1 {
		t.Errorf("org = %q with %d changes, want acmeteam with 1", org.Subdomain, org.SubdomainChanges)
	}
}

func TestRenameLimit(t *testing.T) {
	svc := newRealService(t)
	org := createStarted(t, svc, "acme")
	subs := []string{"acmeone", "acmetwo", "acmethree"}
	t.Cleanup(func() {
		for _, sub := range subs {
			if inst, ok := svc.running(idOf(t, svc, sub)); ok {
				inst.cancel()
				<-inst.exited
			}
		}
	})
	for _, sub := range subs {
		if err := svc.ForOrg(org).Rename(t.Context(), sub); err != nil {
			t.Fatalf("Rename(%q): %v", sub, err)
		}
		org.Subdomain = sub
	}
	if err := svc.ForOrg(org).Rename(t.Context(), "acmefour"); !errors.Is(err, ErrRenameLimit) {
		t.Fatalf("Rename = %v, want ErrRenameLimit", err)
	}
}

func TestRenameRefusesWithMachines(t *testing.T) {
	svc := newRealService(t)
	org := createStarted(t, svc, "acme")
	client, err := svc.Client(idOf(t, svc, "acme"))
	if err != nil {
		t.Fatal(err)
	}
	user, err := client.CreateUser(t.Context(), hscl.CreateUserParams{Name: "alice"})
	if err != nil {
		t.Fatal(err)
	}
	sock := SocketPath(svc.cfg.DataDir, "acme")
	if _, err := client.RegisterNode(t.Context(), user.ID, hstest.PendingNode(t, sock, "laptop")); err != nil {
		t.Fatal(err)
	}

	if err := svc.ForOrg(org).Rename(t.Context(), "acmeteam"); !errors.Is(err, ErrHasMachines) {
		t.Fatalf("Rename = %v, want ErrHasMachines", err)
	}
	if _, err := os.Stat(filepath.Join(svc.cfg.DataDir, "acme")); err != nil {
		t.Errorf("data directory: %v", err)
	}
	if _, err := svc.Ensure(t.Context(), idOf(t, svc, "acme")); err != nil {
		t.Errorf("Ensure: %v", err)
	}
}

func TestRenameFailureKeepsOldSubdomain(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	svc := newRealService(t)
	org := createStarted(t, svc, "acme")
	// The data directory can't be renamed in a read-only parent.
	if err := os.Chmod(svc.cfg.DataDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(svc.cfg.DataDir, 0o755) })

	if err := svc.ForOrg(org).Rename(t.Context(), "acmeteam"); err == nil {
		t.Fatal("Rename succeeded, want error")
	}
	got, err := svc.queries.GetOrganization(t.Context(), org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Subdomain != "acme" || got.SubdomainChanges != 0 {
		t.Errorf("org = %q with %d changes, want acme with 0", got.Subdomain, got.SubdomainChanges)
	}
	if _, err := svc.Ensure(t.Context(), idOf(t, svc, "acme")); err != nil {
		t.Errorf("Ensure(old): %v", err)
	}
}

// TestStaleOrgAfterRename verifies that requests which loaded an organization
// before its rename act on it, and not on a new one with its old subdomain.
func TestStaleOrgAfterRename(t *testing.T) {
	tests := []struct {
		name string
		act  func(ctx context.Context, o *OrgService) error
		// wantRunning and wantFiles are what's left of the renamed organization.
		wantRunning, wantFiles bool
	}{
		{name: "Delete", act: func(ctx context.Context, o *OrgService) error { return o.Delete(ctx) }},
		{name: "Sleep", act: func(ctx context.Context, o *OrgService) error { return o.Sleep(ctx) }, wantFiles: true},
		{name: "Restart", act: func(ctx context.Context, o *OrgService) error { return o.Restart(ctx) }, wantFiles: true, wantRunning: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newRealService(t)
			stale := createStarted(t, svc, "acme")
			if err := svc.ForOrg(stale).Rename(t.Context(), "bravo"); err != nil {
				t.Fatal(err)
			}
			createStarted(t, svc, "acme")
			acme, _ := svc.running(idOf(t, svc, "acme"))
			bravo, _ := svc.running(idOf(t, svc, "bravo"))

			if err := tt.act(t.Context(), svc.ForOrg(stale)); err != nil {
				t.Fatalf("%s: %v", tt.name, err)
			}

			if got, _ := svc.running(idOf(t, svc, "acme")); got != acme || !svc.hasFiles("acme") {
				t.Error("the new organization on the old subdomain was affected")
			}
			got, running := svc.running(idOf(t, svc, "bravo"))
			if running != tt.wantRunning || got == bravo {
				t.Errorf("renamed organization running = %v, same instance = %v, want %v, false", running, got == bravo, tt.wantRunning)
			}
			if files := svc.hasFiles("bravo"); files != tt.wantFiles {
				t.Errorf("renamed organization has files = %v, want %v", files, tt.wantFiles)
			}
		})
	}
}

// TestRenameRecordsFailedStart verifies that a sleeping organization that
// doesn't start for a rename counts as unavailable, as for any other start.
func TestRenameRecordsFailedStart(t *testing.T) {
	svc := newTestService(t)
	o := svc.ForOrg(createStarted(t, svc, "acme"))
	var starts int
	svc.createFn = failingCreateFn(&starts)

	if err := o.Rename(t.Context(), "bravo"); err == nil {
		t.Fatal("Rename succeeded, want the start failure")
	}
	if got := svc.Status(orgOf(t, svc, "acme")); got != StatusUnavailable {
		t.Errorf("Status = %q, want %q", got, StatusUnavailable)
	}
}
