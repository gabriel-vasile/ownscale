package orgs

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/db/sqlcgen"
	"github.com/gabriel-vasile/ownscale/derrors"
)

const (
	// moveTimeout bounds MoveDataDirs, as the server doesn't serve meanwhile.
	moveTimeout = 2 * time.Minute
	// moveCleanupTimeout bounds cleaning up after a failed move.
	moveCleanupTimeout = 10 * time.Second
)

// MoveDataDirs moves the files of organizations whose data directory isn't
// named after their ID to one that is. An organization that can't be moved
// keeps its directory until the next call. It must be called before
// BackUpAll and before any organization starts.
func (s *Service) MoveDataDirs(ctx context.Context) (err error) {
	defer derrors.Wrap(&err, "s.MoveDataDirs()")

	ctx, cancel := context.WithTimeout(ctx, moveTimeout)
	defer cancel()
	orgs, err := s.queries.ListOrganizations(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, org := range orgs {
		// One without a database may still get it restored where it was.
		if org.DataDir == org.ID || !s.hasDatabase(org) {
			continue
		}
		if err := ctx.Err(); err != nil {
			errs = append(errs, err)
			break
		}
		if err := s.moveDataDir(ctx, org); err != nil {
			errs = append(errs, fmt.Errorf("move %q to %q: %w", org.DataDir, org.ID, err))
			continue
		}
		s.logger.Info("moved organization's data directory", "org_id", org.ID, "from", org.DataDir)
	}
	return errors.Join(errs...)
}

// moveDataDir moves org's files to a directory named after its ID. The backup
// of the old directory is kept.
func (s *Service) moveDataDir(ctx context.Context, org sqlcgen.Organization) error {
	oldDir := filepath.Join(s.cfg.DataDir, org.DataDir)
	if err := s.copyDataDir(ctx, org, oldDir); err != nil {
		cleanupCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), moveCleanupTimeout)
		defer cancel()
		return errors.Join(err, s.removeFiles(cleanupCtx, org.ID))
	}
	// On a new machine, a backup that still has the old directory would
	// restore the organization from there, without its later changes.
	if err := s.backups.Sync(ctx, config.DatabaseFile); err != nil {
		return fmt.Errorf("moved, but the new location isn't backed up yet: %w", err)
	}
	return os.RemoveAll(oldDir)
}

// copyDataDir copies oldDir to a directory named after org's ID, and makes org
// use it once its database is backed up.
func (s *Service) copyDataDir(ctx context.Context, org sqlcgen.Organization, oldDir string) error {
	// An interrupted move leaves a partial copy.
	if err := s.removeFiles(ctx, org.ID); err != nil {
		return err
	}
	if err := copyDir(oldDir, filepath.Join(s.cfg.DataDir, org.ID)); err != nil {
		return err
	}
	if err := s.backups.Add(DBFile(org.ID)); err != nil {
		return err
	}
	if err := s.backups.Sync(ctx, DBFile(org.ID)); err != nil {
		return err
	}
	// Not canceled: if it took effect despite an error, the caller would delete
	// the directory in use.
	return s.queries.SetOrganizationDataDir(context.WithoutCancel(ctx), sqlcgen.SetOrganizationDataDirParams{DataDir: org.ID, ID: org.ID})
}

// copyDir copies an organization's directory src to dst. It leaves out
// sockets, which headscale creates again, and Litestream's local state, which
// only matches the replica of src.
func copyDir(src, dst string) error {
	litestreamDir := "." + filepath.Base(DBFile("")) + "-litestream"
	return filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		switch {
		case d.IsDir() && rel == litestreamDir:
			return fs.SkipDir
		case d.IsDir():
			return os.MkdirAll(target, info.Mode().Perm())
		case d.Type().IsRegular():
			return copyFile(path, target, info.Mode().Perm())
		case d.Type()&fs.ModeSocket != 0:
			return nil
		default:
			return fmt.Errorf("can't copy %s: unexpected file type %s", path, d.Type())
		}
	})
}

// copyFile copies src to a new file dst and syncs it, as src is deleted next.
func copyFile(src, dst string, perm fs.FileMode) (err error) {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Close()) }()
	if _, err := io.Copy(out, in); err != nil {
		return err
	}
	return out.Sync()
}
