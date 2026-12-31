package scanner

import (
	"crypto/tls"
	"net/http"
	"time"

	"github.com/gosentinel/gosentinel/internal/config"
)

// NewHTTPClient creates an HTTP client that:
//   - uses SafeDialContext to block private/local IPs unless AllowPrivate is true
//   - enforces TLS certificate verification by default (optional RootCAs is test-only)
//   - disables automatic redirect following so redirects.go can inspect every hop
//   - applies explicit timeouts to prevent hung connections
func NewHTTPClient(cfg config.ScanConfig) *http.Client {
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = config.DefaultTimeout
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS10, // Allow observing legacy servers during passive audit.
		RootCAs:    cfg.RootCAs,
	}

	transport := &http.Transport{
		DialContext:           SafeDialContext(timeout, cfg.AllowPrivate),
		TLSClientConfig:       tlsCfg,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		ExpectContinueTimeout: 2 * time.Second,
		IdleConnTimeout:       10 * time.Second,
		DisableKeepAlives:     true,
		MaxIdleConns:          4,
	}

	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// Return the redirect response directly so we can record and
			// validate each hop explicitly.
			return http.ErrUseLastResponse
		},
	}
}
