// Package cmd implements the ente-immich command line: `serve` (the default)
// and `version`.
package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/RPCU/ente-immich/internal/activity"
	"github.com/RPCU/ente-immich/internal/auth"
	"github.com/RPCU/ente-immich/internal/config"
	"github.com/RPCU/ente-immich/internal/ente"
	"github.com/RPCU/ente-immich/internal/immich"
	"github.com/RPCU/ente-immich/internal/library"
	"github.com/RPCU/ente-immich/internal/server"
	"github.com/RPCU/ente-immich/internal/store"
)

// Version and Commit are set at build time with -ldflags -X.
var (
	Version = "dev"
	Commit  = "unknown"
)

// Execute runs the command named by args and returns the process exit code.
func Execute(args []string) int {
	command := "serve"
	if len(args) > 0 {
		command = args[0]
	}
	switch command {
	case "serve":
		log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
		if err := serve(log); err != nil {
			log.Error("stopped", "error", err)
			return 1
		}
		return 0
	case "version":
		fmt.Printf("ente-immich %s (%s)\n", Version, Commit)
		return 0
	default:
		fmt.Fprintln(os.Stderr, "Usage: ente-immich [serve|version]\n\nSettings are ENTE_IMMICH_* environment variables, see the README.")
		return 2
	}
}

func serve(log *slog.Logger) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cfg, err := config.Load(os.Getenv)
	if err != nil {
		return err
	}
	sealer, err := store.NewSealer(cfg.SealKey)
	if err != nil {
		return err
	}
	openCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	db, err := store.Open(openCtx, cfg.DatabaseURL, sealer)
	cancel()
	if err != nil {
		// The driver's error could quote the DSN: never log it.
		return errors.New("the database at ENTE_IMMICH_DATABASE_URL can't be opened")
	}
	defer db.Close()
	a, err := auth.New(cfg, nil)
	if err != nil {
		return err
	}
	museum := ente.New(cfg.EnteAPI, nil, cfg.StorageHosts)
	libs := library.NewRegistry(museum)
	act := activity.New(nil)
	page, err := server.New(cfg, log, a, museum, db, libs, act)
	if err != nil {
		return err
	}
	api := immich.New(log, db, libs, immich.Options{
		TrustedProxies: cfg.TrustedProxies, UploadDir: cfg.UploadDir,
		Activity: act, PageURL: cfg.PublicURL + cfg.BasePath,
	})
	// Drop libraries (and the keys they hold) an hour after their last
	// request; write activity every minute; switch off keys unused for 90
	// days. The last activity is written at shutdown, after the servers
	// stop.
	jobs, stopJobs := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); libs.Run(jobs) }()
	go func() { defer wg.Done(); act.Run(jobs, db, log, libs.Forget) }()
	defer func() { stopJobs(); wg.Wait() }()
	servers := []*http.Server{
		newServer(":"+cfg.Port, page.Handler(), 30*time.Second, log),
		// JSON answers get 3 minutes (a first sync of a large library);
		// media answers extend their deadline on each write, and uploads
		// their read deadline on each read, instead.
		newServer(":"+cfg.APIPort, api.Handler(), 3*time.Minute, log),
	}
	errCh := make(chan error, len(servers))
	for _, s := range servers {
		go func() { errCh <- s.ListenAndServe() }()
	}
	log.Info("listening", "port", cfg.Port, "api_port", cfg.APIPort, "version", Version)
	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}
	shutdown, cancelShutdown := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelShutdown()
	var errs []error
	for _, s := range servers {
		errs = append(errs, s.Shutdown(shutdown))
	}
	return errors.Join(errs...)
}

func newServer(addr string, h http.Handler, write time.Duration, log *slog.Logger) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      write,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}
