// Package config defines runtime configuration, defaults, exit codes, and
// input validation for GoSentinel scans.
package config

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Application exit codes.
const (
	ExitOK    = 0
	ExitError = 1
	ExitUsage = 2
)

// Supported report output formats.
const (
	FormatTerminal = "terminal"
	FormatJSON     = "json"
)

// Default scanner configuration values.
const (
	DefaultTimeout      = 10 * time.Second
	DefaultMaxRedirects = 10
	DefaultUserAgent    = "GoSentinel/1.0 (+https://github.com/gosentinel/gosentinel; passive HTTP/TLS auditor)"
	MaxResponseBodySize = 2 << 20 // 2 MiB; we only inspect headers, cookies, and status.
)

// ScanConfig holds all validated settings for a single audit run.
type ScanConfig struct {
	TargetURL    string
	ParsedURL    *url.URL
	Format       string
	OutputPath   string
	Timeout      time.Duration
	MaxRedirects int
	AllowPrivate bool
	NoColor      bool
	UserAgent    string

	// RootCAs allows tests to supply a custom trust pool without disabling TLS
	// certificate verification. It is intentionally not exposed as a CLI flag.
	RootCAs *x509.CertPool
}

// DefaultScanConfig returns a ScanConfig pre-populated with safe defaults.
func DefaultScanConfig() ScanConfig {
	return ScanConfig{
		Format:       FormatTerminal,
		Timeout:      DefaultTimeout,
		MaxRedirects: DefaultMaxRedirects,
		AllowPrivate: false,
		NoColor:      false,
		UserAgent:    DefaultUserAgent,
	}
}

// Validate checks and normalizes configuration fields before a scan starts.
func (c *ScanConfig) Validate() error {
	parsed, err := ValidateTargetURL(c.TargetURL)
	if err != nil {
		return err
	}
	c.ParsedURL = parsed
	c.TargetURL = parsed.String()

	c.Format = strings.ToLower(strings.TrimSpace(c.Format))
	if c.Format == "" {
		c.Format = FormatTerminal
	}
	if c.Format != FormatTerminal && c.Format != FormatJSON {
		return fmt.Errorf("unsupported output format %q (expected %q or %q)", c.Format, FormatTerminal, FormatJSON)
	}

	if c.Timeout <= 0 {
		return fmt.Errorf("timeout must be greater than zero (got %s)", c.Timeout)
	}
	if c.MaxRedirects < 0 {
		return fmt.Errorf("max-redirects cannot be negative (got %d)", c.MaxRedirects)
	}
	if c.MaxRedirects > 30 {
		return fmt.Errorf("max-redirects cannot exceed 30 (got %d)", c.MaxRedirects)
	}
	if strings.TrimSpace(c.UserAgent) == "" {
		c.UserAgent = DefaultUserAgent
	}

	return nil
}

// ValidateTargetURL ensures the supplied target is a well-formed HTTP or HTTPS
// URL without embedded credentials.
func ValidateTargetURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return nil, errors.New("target URL is required")
	}

	if !strings.Contains(trimmed, "://") {
		return nil, fmt.Errorf("invalid URL %q: missing scheme (use http:// or https://)", raw)
	}

	parsed, err := url.Parse(trimmed)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", raw, err)
	}

	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, fmt.Errorf("unsupported URL scheme %q (only http and https are allowed)", parsed.Scheme)
	}
	parsed.Scheme = scheme

	host := parsed.Hostname()
	if host == "" {
		return nil, fmt.Errorf("invalid URL %q: missing hostname", raw)
	}

	if parsed.User != nil {
		return nil, errors.New("target URL must not contain embedded credentials")
	}

	// Drop URL fragments since they are never sent to the server.
	parsed.Fragment = ""
	parsed.RawFragment = ""

	if parsed.Path == "" {
		parsed.Path = "/"
	}

	return parsed, nil
}
