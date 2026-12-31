// Package cli implements the command-line interface for GoSentinel using the
// Go standard library flag package.
package cli

import (
	"fmt"
	"io"
	"strings"

	"github.com/gosentinel/gosentinel/internal/config"
)

// Build-time version variables (overridable via -ldflags).
var (
	Version   = "1.0.0"
	Commit    = "dev"
	BuildDate = "unknown"
)

// Run dispatches CLI subcommands and returns a process exit code.
func Run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return config.ExitUsage
	}

	cmd := strings.ToLower(strings.TrimSpace(args[0]))
	switch cmd {
	case "scan":
		return runScan(args[1:], stdout, stderr)
	case "version", "-v", "--version":
		printVersion(stdout)
		return config.ExitOK
	case "help", "-h", "--help":
		printRootUsage(stdout)
		return config.ExitOK
	default:
		fmt.Fprintf(stderr, "Error: unknown command %q\n\n", args[0])
		printRootUsage(stderr)
		return config.ExitUsage
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprintf(w, `GoSentinel - Passive HTTP Security & TLS Configuration Auditor

Usage:
  gosentinel <command> [options]

Commands:
  scan      Audit an authorized HTTP/HTTPS target URL
  version   Display GoSentinel version information
  help      Show this help message

Examples:
  gosentinel scan --url https://example.com
  gosentinel scan --url https://example.com --format json
  gosentinel scan --url https://example.com --format json --output report.json
  gosentinel scan --url https://example.com --timeout 15s

Run "gosentinel scan --help" for all scan flags.

Notice:
  Only scan systems you own or have explicit written authorization to assess.
`)
}
