package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gabriel-vasile/ownscale/auth"
	"github.com/gabriel-vasile/ownscale/auth/oidcprovider"
	"github.com/gabriel-vasile/ownscale/backup"
	"github.com/gabriel-vasile/ownscale/config"
	"github.com/gabriel-vasile/ownscale/control"
	"github.com/gabriel-vasile/ownscale/db"
	"github.com/gabriel-vasile/ownscale/debugserver"
	"github.com/gabriel-vasile/ownscale/handlers"
	"github.com/gabriel-vasile/ownscale/logging"
	"github.com/gabriel-vasile/ownscale/metrics"
	"github.com/gabriel-vasile/ownscale/orgs"
	"github.com/gabriel-vasile/ownscale/server"
	"github.com/gabriel-vasile/ownscale/tlsask"
	"github.com/gabriel-vasile/ownscale/webui"
)

const (
	// shutdownTimeout bounds how long we wait for in-flight requests to finish
	// before forcing the process to exit.
	shutdownTimeout = 30 * time.Second
	// orgsCloseTimeout bounds stopping every organization's headscale.
	orgsCloseTimeout = 30 * time.Second
	// backupCloseTimeout bounds the final sync to the backup replica.
	backupCloseTimeout = 30 * time.Second
)

func main() {
	if err := run(); err != nil {
		// No config/logger may be available yet (e.g. run failed while
		// loading them), so fall back to a minimal default logger.
		slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error("fatal", "error", err)
		os.Exit(1)
	}
}

// run wires up and serves the admin panel, returning (rather than calling
// os.Exit) on failure so every deferred cleanup always runs.
func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	logger, err := logging.New(cfg.Log)
	if err != nil {
		return err
	}

	ctx := context.Background()

	// Deferred first so the records of every later cleanup are sent too.
	logger, stopLogs, err := logging.StartOTLP(ctx, logger)
	if err != nil {
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := stopLogs(ctx); err != nil {
			logger.Error("stop log export", "error", err)
		}
	}()

	unlock, err := orgs.LockDataDir(cfg.DataDir)
	if err != nil {
		return err
	}
	defer unlock()

	// Litestream must outlive every connection to the databases it
	// replicates, so it's closed last, and not at all while a headscale
	// failed to stop: its changes stay in the WAL and sync on next start.
	orgsStopped := true
	backups, err := backup.New(ctx, cfg.Backup, cfg.DataDir, logger)
	if err != nil {
		return err
	}
	defer func() {
		if !orgsStopped {
			logger.Error("skipping final backup sync, some organizations didn't stop")
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), backupCloseTimeout)
		defer cancel()
		if err := backups.Close(ctx); err != nil {
			logger.Error("close backups", "error", err)
		}
	}()

	pool, err := db.Connect(cfg.Database())
	if err != nil {
		return err
	}
	defer pool.Close()
	if err := backups.Add(config.DatabaseFile); err != nil {
		return err
	}

	queries := db.New(pool, logger)

	auth.Setup(cfg.Auth.SessionSecret)
	provider, oidcStorage, err := oidcprovider.New(cfg, queries.Queries)
	if err != nil {
		return err
	}
	h, err := handlers.New(queries, cfg, oidcStorage, logger, backups)
	if err != nil {
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), orgsCloseTimeout)
		defer cancel()
		if err := h.Close(ctx); err != nil {
			orgsStopped = false
			logger.Error("stop organizations", "error", err)
		}
	}()

	requireAuthAPI := func(next http.HandlerFunc) http.HandlerFunc {
		return auth.RequireAuthAPI(queries.Queries, next)
	}
	handler := server.TrustedProxies(cfg.TrustedProxies,
		server.NewMux(h, requireAuthAPI, logger, webui.Handler(cfg.Development), provider))

	// No Read/WriteTimeout: headscale long-polls and funnel WebSockets stay open.
	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	if cfg.DebugAddr != "" {
		dln, err := net.Listen("tcp", cfg.DebugAddr)
		if err != nil {
			return fmt.Errorf("listen on %q: %w", cfg.DebugAddr, err)
		}
		defer dln.Close()
		go func() {
			logger.Info("debug server listening", "addr", cfg.DebugAddr)
			_ = http.Serve(dln, debugserver.Handler())
		}()
	}

	stopMetrics, err := metrics.Start(ctx)
	if err != nil {
		return err
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := stopMetrics(ctx); err != nil {
			logger.Error("stop metrics", "error", err)
		}
	}()

	if cfg.TLSAskAddr != "" {
		aln, err := net.Listen("tcp", cfg.TLSAskAddr)
		if err != nil {
			return fmt.Errorf("listen on %q: %w", cfg.TLSAskAddr, err)
		}
		defer aln.Close()
		askSrv := &http.Server{
			Handler:           tlsask.Handler(queries.Queries, cfg.BaseDomain, cfg.ContentDomain, logger),
			ReadHeaderTimeout: 10 * time.Second,
		}
		go func() {
			logger.Info("tls ask server listening", "addr", cfg.TLSAskAddr)
			_ = askSrv.Serve(aln)
		}()
	}

	cln, err := listenControl(cfg.DataDir)
	if err != nil {
		return err
	}
	defer cln.Close()
	ctlSrv := &http.Server{
		Handler:           control.Handler(h.DeleteOrganization, logger),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() { _ = ctlSrv.Serve(cln) }()

	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	h.Start(ctx)

	// Listen before RegisterUpstreamOIDC because that call needs the server to be up.
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return fmt.Errorf("listen on %q: %w", cfg.Addr, err)
	}
	serveErr := make(chan error, 1)
	go func() {
		logger.Info("listening", "addr", cfg.Addr)
		serveErr <- srv.Serve(ln)
	}()

	if cfg.Auth.UpstreamOIDC.Enabled() {
		if err := auth.RegisterUpstreamOIDC(
			cfg.Auth.UpstreamOIDC.Issuer,
			cfg.Auth.UpstreamOIDC.ClientID,
			cfg.Auth.UpstreamOIDC.ClientSecret,
			cfg.Auth.UpstreamOIDC.CallbackURL); err != nil {
			return err
		}
	}
	if cfg.Auth.Google.Enabled() {
		auth.RegisterGoogle(
			cfg.Auth.Google.ClientID,
			cfg.Auth.Google.ClientSecret,
			cfg.Auth.Google.CallbackURL,
			auth.GoogleURLsFor(cfg.FakeProvidersURL))
	}
	if cfg.Auth.Microsoft.Enabled() {
		baseURL := auth.MicrosoftURL
		if cfg.FakeProvidersURL != "" {
			baseURL = cfg.FakeProvidersURL + "/microsoft"
		}
		auth.RegisterMicrosoft(
			cfg.Auth.Microsoft.ClientID,
			cfg.Auth.Microsoft.ClientSecret,
			cfg.Auth.Microsoft.CallbackURL,
			baseURL)
	}
	if cfg.Auth.GitHub.Enabled() {
		auth.RegisterGitHub(
			cfg.Auth.GitHub.ClientID,
			cfg.Auth.GitHub.ClientSecret,
			cfg.Auth.GitHub.CallbackURL,
			auth.GitHubURLsFor(cfg.FakeProvidersURL))
	}

	select {
	case err := <-serveErr:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: %w", err)
		}
	case <-ctx.Done():
		stop()
		logger.Info("shutting down (signal received), waiting for in-flight requests...")

		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			logger.Error("graceful shutdown failed", "error", err)
			if closeErr := srv.Close(); closeErr != nil {
				logger.Error("close failed", "error", closeErr)
			}
		}
		logger.Info("shutdown complete")
	}
	return nil
}

// listenControl listens on the control socket osa uses to reach this
// server. The caller holds the data dir lock, so a socket file left there
// belongs to a process that's gone.
func listenControl(dataDir string) (net.Listener, error) {
	path := control.SocketPath(dataDir)
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen on %q: %w", path, err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}
