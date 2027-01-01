package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/peterbourgon/ff/v4"
	"github.com/pressly/goose/v3"
	"github.com/rs/zerolog"

	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/orgs"
)

// checkOrganizations starts every organization's headscale from copies of
// cfg's databases in workDir, after applying this version's migrations to
// the copy of Ownscale's own database, and reports each organization to
// out. It fails if any organization doesn't start. The databases in
// cfg.DataDir are only read, so it can run while the server does.
func checkOrganizations(ctx context.Context, out io.Writer, cfg *config.Config, logger *slog.Logger, workDir string) error {
	if !exists(cfg.Database()) {
		fmt.Fprintln(out, "no database yet, nothing to check")
		return nil
	}
	work := *cfg
	work.DataDir = workDir
	if err := snapshotDB(ctx, cfg.Database(), work.Database()); err != nil {
		return err
	}
	pool, err := db.Connect(work.Database())
	if err != nil {
		return err
	}
	defer pool.Close()
	provider, err := gooseProvider(pool)
	if err != nil {
		return err
	}
	if err := checkNotNewer(ctx, provider); err != nil {
		return err
	}
	if _, err := provider.Up(ctx); err != nil {
		return fmt.Errorf("migrate: %w", err)
	}
	queries := db.New(pool, logger)
	// No issuer: it's only used to create organizations. No backups: the
	// copies are thrown away.
	svc, err := orgs.NewService(queries, &work, "", logger, nil)
	if err != nil {
		return err
	}
	defer svc.Close(ctx) //nolint:errcheck // every instance is stopped already

	organizations, err := queries.ListOrganizations(ctx)
	if err != nil {
		return fmt.Errorf("list organizations: %w", err)
	}
	failed := 0
	for _, org := range organizations {
		live := filepath.Join(cfg.DataDir, orgs.DBFile(org.Subdomain))
		// The server refuses these too, before and after the upgrade;
		// osa verify organizations reports them.
		if !exists(live) {
			fmt.Fprintf(out, "%s: skipped, no database\n", org.Subdomain)
			continue
		}
		err := snapshotDB(ctx, live, filepath.Join(workDir, orgs.DBFile(org.Subdomain)))
		if err == nil {
			err = svc.CheckStart(ctx, org.ID)
		}
		// One copy at a time, so the check needs room for the largest only.
		if rmErr := os.RemoveAll(filepath.Join(workDir, org.Subdomain)); rmErr != nil && err == nil {
			err = rmErr
		}
		if err != nil {
			failed++
			fmt.Fprintf(out, "%s: FAILED: %v\n", org.Subdomain, err)
			continue
		}
		fmt.Fprintf(out, "%s: ok\n", org.Subdomain)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d organizations would not start", failed, len(organizations))
	}
	return nil
}

// checkNotNewer fails if provider's database has migrations this version
// doesn't know. Up ignores them, but they may have removed columns this
// version's queries need.
func checkNotNewer(ctx context.Context, provider *goose.Provider) error {
	current, err := provider.GetDBVersion(ctx)
	if err != nil {
		return fmt.Errorf("database version: %w", err)
	}
	sources := provider.ListSources()
	latest := sources[len(sources)-1].Version
	if current > latest {
		return fmt.Errorf("database is at migration %d, newer than this version's latest, %d: "+
			"back it up and run \"osa migrate down\" with the newer version first", current, latest)
	}
	return nil
}

// snapshotDB writes a consistent copy of the SQLite database at src to dst,
// including what is still only in src's WAL. The read-only connection
// never changes src, not even with a checkpoint when it closes; at most it
// creates src's empty -wal and -shm files, as any connection would.
func snapshotDB(ctx context.Context, src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	conn, err := sql.Open("sqlite", "file:"+src+"?mode=ro&_pragma=busy_timeout(5000)")
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, "VACUUM INTO ?", dst); err != nil {
		return fmt.Errorf("copy %s: %w", src, err)
	}
	return nil
}

func exists(path string) bool {
	_, err := os.Stat(path)
	return !errors.Is(err, fs.ErrNotExist)
}

// newCheckCommand builds the "check" subcommand group, which tells whether
// this version starts on the current data before an upgrade switches to it.
func newCheckCommand(rootFlags *ff.FlagSet) *ff.Command {
	checkFlags := ff.NewFlagSet("check").SetParent(rootFlags)
	checkCmd := &ff.Command{
		Name:      "check",
		Usage:     "osa check SUBCOMMAND ...",
		ShortHelp: "check that this version starts on the current data",
		Flags:     checkFlags,
	}
	checkCmd.Subcommands = append(checkCmd.Subcommands, newCheckOrganizationsCommand(checkFlags))
	return checkCmd
}

func newCheckOrganizationsCommand(parent *ff.FlagSet) *ff.Command {
	flags := ff.NewFlagSet("check organizations").SetParent(parent)
	return &ff.Command{
		Name:      "organizations",
		Usage:     "osa check organizations",
		ShortHelp: "start every organization's headscale on a copy of its data",
		LongHelp: `From time to time Headscale would make changes WRT what
counts as a valid config. After such a version of Headscale is released,
the organizations running an invalid config would refuse to start up.
To avoid the situation where organizations are down and just some
errors are logged, the check command validates the configs.
It also fails if a newer version has migrated the database, as this
version may not work with it.`,
		Flags: flags,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 0 {
				return errors.New("usage: osa check organizations")
			}
			cfg, logger, err := loadConfigAndLogger()
			if err != nil {
				return err
			}
			// Failures come back as errors; headscale's own logs would
			// bury the report.
			zerolog.SetGlobalLevel(zerolog.Disabled)
			workDir, err := os.MkdirTemp("", "osa-check-")
			if err != nil {
				return err
			}
			defer os.RemoveAll(workDir)
			return checkOrganizations(ctx, os.Stdout, cfg, logger, workDir)
		},
	}
}
