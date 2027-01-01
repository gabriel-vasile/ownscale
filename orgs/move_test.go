package orgs

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gabriel-vasile/ownscale/backup"
	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/hscl"
	"github.com/gabriel-vasile/ownscale/hscl/hstest"
)

// moveFixture is a data directory as left by a crash, with one organization
// that has a headscale user alice and keeps its files in "acme".
type moveFixture struct {
	cfg        config.Config
	backupCfg  config.BackupConfig
	replicaDir string
	org        sqlcgen.Organization
}

func newMoveFixture(t *testing.T) *moveFixture {
	t.Helper()
	ctx := t.Context()
	src, pool := newRealServiceDB(t)
	org := createStarted(t, src, "acme")
	client, err := src.Ensure(ctx, org.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.CreateUser(ctx, hscl.CreateUserParams{Name: "alice"}); err != nil {
		t.Fatal(err)
	}

	f := &moveFixture{cfg: *src.cfg, replicaDir: t.TempDir()}
	f.cfg.DataDir = hstest.TempDir(t)
	f.backupCfg = config.BackupConfig{ReplicaURL: "file://" + f.replicaDir, SyncInterval: 10 * time.Millisecond}
	// Copied while headscale runs, so changes are still in the WAL.
	oldDir := filepath.Join(f.cfg.DataDir, "acme")
	if err := copyDir(filepath.Join(src.cfg.DataDir, org.DataDir), oldDir); err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: SocketPath(f.cfg.DataDir, "acme"), Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false)
	ln.Close()

	if _, err := pool.Exec("UPDATE organizations SET data_dir = 'acme'"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec("VACUUM INTO ?", f.cfg.Database()); err != nil {
		t.Fatal(err)
	}
	f.org = org
	return f
}

// run calls do with a service on the fixture's data directory, as one run of
// the server.
func (f *moveFixture) run(t *testing.T, do func(svc *Service)) {
	t.Helper()
	ctx := context.Background()
	logger := slog.New(slog.DiscardHandler)
	r, err := backup.New(ctx, f.backupCfg, f.cfg.DataDir, logger)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close(ctx)
	pool, err := db.Connect(f.cfg.Database())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if err := r.Add(config.DatabaseFile); err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(db.New(pool, logger), &f.cfg, "https://auth.example.com", logger, r)
	if err != nil {
		t.Fatal(err)
	}
	svc.derpMap.Store(testDERPMap(1))
	defer svc.Close(ctx)
	do(svc)
}

// check fails the test unless the organization starts from wantDir and still
// has its user.
func (f *moveFixture) check(t *testing.T, svc *Service, wantDir string) {
	t.Helper()
	ctx := t.Context()
	if got := orgOf(t, svc, "acme").DataDir; got != wantDir {
		t.Errorf("data_dir = %q, want %q", got, wantDir)
	}
	client, err := svc.Ensure(ctx, f.org.ID)
	if err != nil {
		t.Fatalf("Ensure: %v", err)
	}
	users, err := client.ListUsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range users {
		if u.Name == "alice" {
			return
		}
	}
	t.Errorf("users = %v, want alice among them", users)
}

func (f *moveFixture) exists(t *testing.T, dir string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(f.cfg.DataDir, dir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	return err == nil
}

// restoreElsewhere points the fixture to an empty data directory and restores
// its databases there, like a new machine does.
func (f *moveFixture) restoreElsewhere(t *testing.T, orgDir string) {
	t.Helper()
	f.cfg.DataDir = hstest.TempDir(t)
	for _, relPath := range []string{config.DatabaseFile, DBFile(orgDir)} {
		if err := backup.Restore(t.Context(), f.backupCfg, io.Discard, f.cfg.DataDir, relPath); err != nil {
			t.Fatalf("Restore(%s): %v", relPath, err)
		}
	}
}

func TestMoveDataDirs(t *testing.T) {
	tests := []struct {
		name string
		// before runs ahead of the move.
		before func(t *testing.T, f *moveFixture)
	}{
		{name: "first attempt", before: func(*testing.T, *moveFixture) {}},
		{name: "interrupted while copying", before: func(t *testing.T, f *moveFixture) {
			dir := filepath.Join(f.cfg.DataDir, f.org.ID)
			if err := os.Mkdir(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "db.sqlite"), []byte("partial"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "interrupted after backing up the copy", before: func(t *testing.T, f *moveFixture) {
			f.run(t, func(svc *Service) {
				if err := copyDir(filepath.Join(f.cfg.DataDir, "acme"), filepath.Join(f.cfg.DataDir, f.org.ID)); err != nil {
					t.Fatal(err)
				}
				if err := svc.backups.Add(DBFile(f.org.ID)); err != nil {
					t.Fatal(err)
				}
				if err := svc.backups.Sync(t.Context(), DBFile(f.org.ID)); err != nil {
					t.Fatal(err)
				}
			})
		}},
		{name: "replica failed before", before: func(t *testing.T, f *moveFixture) {
			// A file where the replica's directory goes.
			blocker := filepath.Join(f.replicaDir, f.org.ID)
			if err := os.WriteFile(blocker, nil, 0o600); err != nil {
				t.Fatal(err)
			}
			f.run(t, func(svc *Service) {
				if err := svc.MoveDataDirs(t.Context()); err == nil {
					t.Error("MoveDataDirs succeeded without a working replica")
				}
				f.check(t, svc, "acme")
				if f.exists(t, f.org.ID) {
					t.Error("partial copy left behind")
				}
			})
			if err := os.Remove(blocker); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newMoveFixture(t)
			tt.before(t, f)

			// Not started here, so the restored backup is the move's own.
			f.run(t, func(svc *Service) {
				if err := svc.MoveDataDirs(t.Context()); err != nil {
					t.Fatalf("MoveDataDirs: %v", err)
				}
			})
			if f.exists(t, "acme") {
				t.Error("old directory still exists")
			}
			f.run(t, func(svc *Service) {
				if err := svc.MoveDataDirs(t.Context()); err != nil {
					t.Fatalf("second MoveDataDirs: %v", err)
				}
				f.check(t, svc, f.org.ID)
			})

			f.restoreElsewhere(t, f.org.ID)
			f.run(t, func(svc *Service) { f.check(t, svc, f.org.ID) })
		})
	}
}

// TestMoveDataDirsMissingDatabase checks that an organization whose database is
// missing keeps its directory, where it's restored to.
func TestMoveDataDirsMissingDatabase(t *testing.T) {
	f := newMoveFixture(t)
	if err := os.RemoveAll(filepath.Join(f.cfg.DataDir, "acme")); err != nil {
		t.Fatal(err)
	}
	f.run(t, func(svc *Service) {
		if err := svc.MoveDataDirs(t.Context()); err != nil {
			t.Fatalf("MoveDataDirs: %v", err)
		}
		if got := orgOf(t, svc, "acme").DataDir; got != "acme" {
			t.Errorf("data_dir = %q, want acme", got)
		}
	})
}
