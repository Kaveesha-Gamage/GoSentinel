package cli

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/gosentinel/gosentinel/internal/analyzer"
	"github.com/gosentinel/gosentinel/internal/config"
	"github.com/gosentinel/gosentinel/internal/reporter"
	"github.com/gosentinel/gosentinel/internal/scanner"
)

func runScan(args []string, stdout, stderr io.Writer) int {
	cfg := config.DefaultScanConfig()

	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.TargetURL, "url", "", "Target HTTP or HTTPS URL to audit (required)")
	fs.StringVar(&cfg.Format, "format", cfg.Format, "Output format: terminal or json")
	fs.StringVar(&cfg.OutputPath, "output", "", "Optional file path to save the generated report")
	fs.DurationVar(&cfg.Timeout, "timeout", cfg.Timeout, "Per-request/handshake timeout (e.g. 10s, 15s)")
	fs.IntVar(&cfg.MaxRedirects, "max-redirects", cfg.MaxRedirects, "Maximum number of HTTP redirects to follow (0-30)")
	fs.BoolVar(&cfg.AllowPrivate, "allow-private", cfg.AllowPrivate, "Allow scanning private, loopback, or local addresses (authorized lab use only)")
	fs.BoolVar(&cfg.NoColor, "no-color", cfg.NoColor, "Disable ANSI colors in terminal output")
	fs.StringVar(&cfg.UserAgent, "user-agent", cfg.UserAgent, "Custom User-Agent header sent with requests")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: gosentinel scan --url <http(s)://target> [options]\n\nOptions:\n")
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return config.ExitOK
		}
		return config.ExitUsage
	}

	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "Error: unexpected positional arguments: %v\n\n", fs.Args())
		fs.Usage()
		return config.ExitUsage
	}

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "Error: %v\n", err)
		return config.ExitUsage
	}

	// Respect the standard NO_COLOR convention.
	if os.Getenv("NO_COLOR") != "" {
		cfg.NoColor = true
	}

	// Give headroom for target trace + HTTP probe + TLS check.
	overallTimeout := cfg.Timeout * 3
	if overallTimeout < cfg.Timeout {
		overallTimeout = cfg.Timeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), overallTimeout)
	defer cancel()

	report := scanner.Run(ctx, cfg, Version)
	analyzer.Analyze(report)

	var buf bytes.Buffer
	var renderErr error
	switch cfg.Format {
	case config.FormatJSON:
		renderErr = reporter.WriteJSON(&buf, report)
	default:
		noColor := cfg.NoColor || cfg.OutputPath != ""
		renderErr = reporter.WriteTerminal(&buf, report, reporter.TerminalOptions{NoColor: noColor})
	}
	if renderErr != nil {
		fmt.Fprintf(stderr, "Error: %v\n", renderErr)
		return config.ExitError
	}

	if cfg.OutputPath != "" {
		if err := writeReportFile(cfg.OutputPath, buf.Bytes()); err != nil {
			fmt.Fprintf(stderr, "Error: failed to write report to %q: %v\n", cfg.OutputPath, err)
			return config.ExitError
		}
		fmt.Fprintf(stderr, "Report saved to %s\n", cfg.OutputPath)
	} else {
		if _, err := io.Copy(stdout, &buf); err != nil {
			fmt.Fprintf(stderr, "Error: failed to write report output: %v\n", err)
			return config.ExitError
		}
	}

	// Signal failure to callers/CI when neither HTTP nor TLS could be reached.
	if report.HTTP.StatusCode == 0 && !report.Target.HTTPSAvailable && len(report.Errors) > 0 {
		return config.ExitError
	}

	return config.ExitOK
}

func writeReportFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}
