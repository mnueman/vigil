// Command server runs the ledger API, the internal admin listener and the
// background worker in one process.
package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	_ "github.com/lib/pq"

	"github.com/acornbill/ledger/internal/auth"
	_ "github.com/acornbill/ledger/internal/buildinfo"
	"github.com/acornbill/ledger/internal/config"
	"github.com/acornbill/ledger/internal/httpapi"
	"github.com/acornbill/ledger/internal/payments"
	"github.com/acornbill/ledger/internal/pdf"
	"github.com/acornbill/ledger/internal/storage"
	"github.com/acornbill/ledger/internal/store"
	"github.com/acornbill/ledger/internal/webhook"
	"github.com/acornbill/ledger/internal/worker"
)

var version = "dev"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(logger); err != nil {
		logger.Error("server exited", "err", err)
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	logger.Info("starting ledger", "version", version, "env", cfg.Env)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	db, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer db.Close()
	if err := db.Migrate(ctx); err != nil {
		return err
	}

	files, err := storage.NewDisk(cfg.DataDir)
	if err != nil {
		return err
	}

	api := httpapi.New(httpapi.Deps{
		Config:   cfg,
		Logger:   logger,
		Store:    db,
		Files:    files,
		Verifier: auth.NewVerifier(cfg.JWTSecret, cfg.JWTIssuer, cfg.JWTAudience),
		PDF:      pdf.NewRenderer(cfg.PDFBinary, files),
		Payments: payments.NewClient(cfg.PaymentsAPIURL, cfg.PaymentsAPIKey),
	})

	sender := webhook.NewSender(webhook.NewSafeClient(cfg.WebhookTimeout, cfg.AllowPrivateWebhooks))
	go worker.New(logger, db, sender, files).Run(ctx)

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           api.Routes(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	adminSrv := &http.Server{
		Addr:              cfg.AdminAddr,
		Handler:           api.AdminRoutes(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	errc := make(chan error, 2)
	go func() { errc <- listen(logger, "api", srv) }()
	go func() { errc <- listen(logger, "admin", adminSrv) }()

	select {
	case <-ctx.Done():
		logger.Info("shutting down")
	case err = <-errc:
		logger.Error("listener failed", "err", err)
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_ = adminSrv.Shutdown(shutdownCtx)
	if serr := srv.Shutdown(shutdownCtx); serr != nil {
		return serr
	}
	return err
}

func listen(logger *slog.Logger, name string, srv *http.Server) error {
	logger.Info("listening", "listener", name, "addr", srv.Addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
