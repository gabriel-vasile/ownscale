package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"

	"github.com/peterbourgon/ff/v4"
	"github.com/pressly/goose/v3"

	"github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/derrors"
)

// newMigrateCommand builds the "migrate" subcommand group (up/down/status),
// which applies schema migrations (embedded from db/migrations)
// against the sqlite database configured via OWNSCALE_* env vars, using
// goose as a library.
func newMigrateCommand(rootFlags *ff.FlagSet) *ff.Command {
	migrateFlags := ff.NewFlagSet("migrate").SetParent(rootFlags)
	migrateCmd := &ff.Command{
		Name:      "migrate",
		Usage:     "osa migrate SUBCOMMAND ...",
		ShortHelp: "run schema migrations",
		Flags:     migrateFlags,
	}

	migrateCmd.Subcommands = append(migrateCmd.Subcommands,
		newMigrateUpCommand(migrateFlags),
		newMigrateDownCommand(migrateFlags),
		newMigrateStatusCommand(migrateFlags),
	)
	return migrateCmd
}

// newGooseProvider loads config, builds a logger, connects to the DB, and
// constructs a goose.Provider over the embedded migrations. It's called at
// the start of every migrate subcommand's Exec.
func newGooseProvider() (*goose.Provider, *slog.Logger, error) {
	cfg, logger, err := loadConfigAndLogger()
	if err != nil {
		return nil, nil, err
	}

	pool, err := db.Connect(cfg.Database())
	if err != nil {
		return nil, nil, err
	}
	provider, err := gooseProvider(pool)
	if err != nil {
		return nil, nil, err
	}
	return provider, logger, nil
}

// migrateAll applies every pending migration.
func migrateAll(ctx context.Context) (err error) {
	defer derrors.Wrap(&err, "migrateAll()")

	provider, _, err := newGooseProvider()
	if err != nil {
		return err
	}
	_, err = provider.Up(ctx)
	return errors.Join(err, provider.Close())
}

// gooseProvider returns a goose.Provider applying the embedded migrations
// to pool.
func gooseProvider(pool *sql.DB) (*goose.Provider, error) {
	migrationsFS, err := fs.Sub(db.MigrationsFS, "migrations")
	if err != nil {
		return nil, fmt.Errorf("migrations fs: %w", err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, pool, migrationsFS)
	if err != nil {
		return nil, fmt.Errorf("goose provider: %w", err)
	}
	return provider, nil
}

func newMigrateUpCommand(parent *ff.FlagSet) *ff.Command {
	flags := ff.NewFlagSet("migrate up").SetParent(parent)
	return &ff.Command{
		Name:      "up",
		Usage:     "osa migrate up [FLAGS]",
		ShortHelp: "apply the next pending migration",
		Flags:     flags,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 0 {
				return fmt.Errorf("usage: osa migrate up")
			}
			provider, _, err := newGooseProvider()
			if err != nil {
				return err
			}
			return migrateUp(ctx, provider)
		},
	}
}

func newMigrateDownCommand(parent *ff.FlagSet) *ff.Command {
	flags := ff.NewFlagSet("migrate down").SetParent(parent)
	return &ff.Command{
		Name:      "down",
		Usage:     "osa migrate down [FLAGS]",
		ShortHelp: "revert the last applied migration",
		Flags:     flags,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 0 {
				return fmt.Errorf("usage: osa migrate down")
			}
			provider, _, err := newGooseProvider()
			if err != nil {
				return err
			}
			return migrateDown(ctx, provider)
		},
	}
}

func newMigrateStatusCommand(parent *ff.FlagSet) *ff.Command {
	flags := ff.NewFlagSet("migrate status").SetParent(parent)
	return &ff.Command{
		Name:      "status",
		Usage:     "osa migrate status [FLAGS]",
		ShortHelp: "show the status of all migrations",
		Flags:     flags,
		Exec: func(ctx context.Context, args []string) error {
			if len(args) != 0 {
				return fmt.Errorf("usage: osa migrate status")
			}
			provider, _, err := newGooseProvider()
			if err != nil {
				return err
			}
			return migrateStatus(ctx, provider)
		},
	}
}

// migrateUp applies exactly one pending migration.
func migrateUp(ctx context.Context, provider *goose.Provider) error {
	result, err := provider.UpByOne(ctx)
	if err != nil {
		if errors.Is(err, goose.ErrNoNextVersion) {
			fmt.Println("no pending migrations")
			return nil
		}
		return fmt.Errorf("up: %w", err)
	}
	fmt.Printf("applied %s (%s)\n", result.Source.Path, result.Duration)
	return nil
}

// migrateDown reverts exactly one applied migration.
func migrateDown(ctx context.Context, provider *goose.Provider) error {
	result, err := provider.Down(ctx)
	if err != nil {
		return fmt.Errorf("down: %w", err)
	}
	fmt.Printf("reverted %s (%s)\n", result.Source.Path, result.Duration)
	return nil
}

// migrateStatus prints the state of every known migration.
func migrateStatus(ctx context.Context, provider *goose.Provider) error {
	statuses, err := provider.Status(ctx)
	if err != nil {
		return fmt.Errorf("status: %w", err)
	}
	for _, s := range statuses {
		state := string(s.State)
		if s.State == goose.StateApplied {
			fmt.Printf("%-20s %-10s applied at %s\n", s.Source.Path, state, s.AppliedAt)
		} else {
			fmt.Printf("%-20s %-10s\n", s.Source.Path, state)
		}
	}
	return nil
}
