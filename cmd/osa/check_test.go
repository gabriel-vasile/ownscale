package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"tailscale.com/tailcfg"

	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/hscl/hstest"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// newLiveData returns the config of a data directory holding a migrated
// Ownscale database and organizations subdomains, each started once, as a
// server leaves it.
func newLiveData(t *testing.T, subdomains ...string) *config.Config {
	t.Helper()
	zerolog.SetGlobalLevel(zerolog.Disabled)
	derp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(&tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {RegionID: 1, RegionCode: "r1", Nodes: []*tailcfg.DERPNode{{Name: "1a", RegionID: 1, HostName: "derp.example.com"}}},
		}})
	}))
	t.Cleanup(derp.Close)
	cfg := &config.Config{
		DataDir:       hstest.TempDir(t),
		BaseDomain:    "example.com",
		ContentDomain: "example.com",
		FastOrgs:      true,
		DERPMapURL:    derp.URL,
	}
	if len(subdomains) == 0 {
		return cfg
	}

	logger := slog.New(slog.DiscardHandler)
	pool, err := db.Connect(cfg.Database())
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	provider, err := gooseProvider(pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Up(t.Context()); err != nil {
		t.Fatal(err)
	}
	svc, err := orgs.NewService(db.New(pool, logger), cfg, "", logger, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, sub := range subdomains {
		if _, err := svc.Create(t.Context(), sub); err != nil {
			t.Fatalf("Create(%q): %v", sub, err)
		}
	}
	if err := svc.Close(t.Context()); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// storePolicy makes policy subdomain's current headscale policy, as an
// older headscale may have accepted it.
func storePolicy(t *testing.T, cfg *config.Config, subdomain, policy string) {
	t.Helper()
	conn, err := sql.Open("sqlite", filepath.Join(cfg.DataDir, orgs.DBFile(subdomain)))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Exec("INSERT INTO policies (data, created_at, updated_at) VALUES (?, datetime('now'), datetime('now'))", policy); err != nil {
		t.Fatal(err)
	}
}

// fileHashes returns the SHA-256 of every file under dir, by relative path.
func fileHashes(t *testing.T, dir string) map[string][sha256.Size]byte {
	t.Helper()
	hashes := map[string][sha256.Size]byte{}
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, path)
		hashes[rel] = sha256.Sum256(data)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hashes
}

func TestCheckOrganizations(t *testing.T) {
	tests := []struct {
		name     string
		orgs     []string
		breakFn  func(t *testing.T, cfg *config.Config)
		wantErr  bool
		wantLine []string
	}{
		{
			name:     "no database yet",
			wantLine: []string{"no database yet, nothing to check"},
		},
		{
			name:     "every organization starts",
			orgs:     []string{"acme", "beta"},
			wantLine: []string{"acme: ok", "beta: ok"},
		},
		{
			name: "policy the new version refuses",
			orgs: []string{"acme", "beta"},
			breakFn: func(t *testing.T, cfg *config.Config) {
				storePolicy(t, cfg, "acme", `{"tagOwners": {"tag:server": ["user:*@example.com"]}}`)
			},
			wantErr:  true,
			wantLine: []string{"acme: FAILED: ", "beta: ok"},
		},
		{
			name: "missing database",
			orgs: []string{"acme", "beta"},
			breakFn: func(t *testing.T, cfg *config.Config) {
				if err := os.Remove(filepath.Join(cfg.DataDir, orgs.DBFile("beta"))); err != nil {
					t.Fatal(err)
				}
			},
			wantLine: []string{"acme: ok", "beta: skipped, no database"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := newLiveData(t, tt.orgs...)
			if tt.breakFn != nil {
				tt.breakFn(t, cfg)
			}
			before := fileHashes(t, cfg.DataDir)
			workDir := hstest.TempDir(t)

			var out bytes.Buffer
			err := checkOrganizations(t.Context(), &out, cfg, slog.New(slog.DiscardHandler), workDir)
			if (err != nil) != tt.wantErr {
				t.Fatalf("checkOrganizations() error = %v, wantErr %v\n%s", err, tt.wantErr, out.String())
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(lines) != len(tt.wantLine) {
				t.Fatalf("output:\n%s\nwant lines starting with %q", out.String(), tt.wantLine)
			}
			for i, want := range tt.wantLine {
				if !strings.HasPrefix(lines[i], want) {
					t.Errorf("line %d = %q, want prefix %q", i, lines[i], want)
				}
			}

			after := fileHashes(t, cfg.DataDir)
			for path, sum := range before {
				if after[path] != sum {
					t.Errorf("%s changed", path)
				}
			}
			// Opening a WAL database creates these, as the server's own
			// connections do; an empty WAL holds no changes.
			empty := sha256.Sum256(nil)
			for path, sum := range after {
				if _, ok := before[path]; ok || strings.HasSuffix(path, "-shm") {
					continue
				}
				if !strings.HasSuffix(path, "-wal") || sum != empty {
					t.Errorf("%s written to the data directory", path)
				}
			}
			for _, sub := range tt.orgs {
				if exists(filepath.Join(workDir, sub)) {
					t.Errorf("copy of %s left in the work directory", sub)
				}
			}
		})
	}
}
