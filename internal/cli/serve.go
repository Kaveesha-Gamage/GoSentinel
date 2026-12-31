package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/gosentinel/gosentinel/internal/config"
	"github.com/gosentinel/gosentinel/internal/server"
)

func runServe(args []string, stdout, stderr io.Writer) int {
	opts := server.Options{
		Host:            "127.0.0.1",
		Port:            8080,
		DefaultTimeout:  config.DefaultTimeout,
		DefaultMaxRedir: config.DefaultMaxRedirects,
		AllowPrivate:    false,
		Version:         Version,
	}

	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&opts.Host, "host", opts.Host, "Interface address to bind (default localhost for safety)")
	fs.IntVar(&opts.Port, "port", opts.Port, "TCP port to listen on (1-65535)")
	fs.DurationVar(&opts.DefaultTimeout, "timeout", opts.DefaultTimeout, "Default per-request/handshake timeout")
	fs.IntVar(&opts.DefaultMaxRedir, "max-redirects", opts.DefaultMaxRedir, "Default maximum redirects to follow (0-30)")
	fs.BoolVar(&opts.AllowPrivate, "allow-private", opts.AllowPrivate, "Permit scanning private, loopback, or local addresses from the web UI (authorized lab use only)")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: gosentinel serve [options]\n\nOptions:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return config.ExitOK
		}
		return config.ExitUsage
	}

	if opts.Port < 1 || opts.Port > 65535 {
		fmt.Fprintf(stderr, "Error: port must be between 1 and 65535 (got %d)\n", opts.Port)
		return config.ExitUsage
	}
	if opts.DefaultTimeout <= 0 {
		fmt.Fprintf(stderr, "Error: timeout must be greater than zero (got %s)\n", opts.DefaultTimeout)
		return config.ExitUsage
	}
	if opts.DefaultMaxRedir < 0 || opts.DefaultMaxRedir > 30 {
		fmt.Fprintf(stderr, "Error: max-redirects must be between 0 and 30 (got %d)\n", opts.DefaultMaxRedir)
		return config.ExitUsage
	}

	app, err := server.New(opts)
	if err != nil {
		fmt.Fprintf(stderr, "Error: failed to initialize server: %v\n", err)
		return config.ExitError
	}

	httpServer := &http.Server{
		Addr:              app.Address(),
		Handler:           app.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		errCh <- httpServer.ListenAndServe()
	}()

	policyLabel := "enabled (private/loopback blocked)"
	if opts.AllowPrivate {
		policyLabel = "opt-in enabled (authorized lab targets allowed)"
	}

	fmt.Fprintf(stdout, `GoSentinel %s web dashboard running
  URL              : http://%s
  Private-IP guard : %s
  Default timeout  : %s
  Max redirects    : %d

Press Ctrl+C to stop.
`, Version, app.Address(), policyLabel, opts.DefaultTimeout, opts.DefaultMaxRedir)

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			fmt.Fprintf(stderr, "Error: server failed: %v\n", err)
			return config.ExitError
		}
		return config.ExitOK
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
		fmt.Fprintf(stdout, "\nGoSentinel server stopped.\n")
		return config.ExitOK
	}
}
