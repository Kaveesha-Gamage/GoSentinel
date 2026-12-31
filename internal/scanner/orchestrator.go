package scanner

import (
	"context"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/gosentinel/gosentinel/internal/config"
	"github.com/gosentinel/gosentinel/internal/models"
)

// Run executes all passive scanner modules against the configured target URL
// and returns a populated ScanReport (without analyzed findings yet).
func Run(ctx context.Context, cfg config.ScanConfig, toolVersion string) *models.ScanReport {
	started := time.Now().UTC()

	report := &models.ScanReport{
		SchemaVersion: models.SchemaVersion,
		Metadata: models.ScanMetadata{
			ToolName:    "GoSentinel",
			ToolVersion: toolVersion,
			StartedAt:   started,
		},
		Target: models.TargetInfo{
			InputURL: cfg.TargetURL,
			Scheme:   cfg.ParsedURL.Scheme,
			Host:     cfg.ParsedURL.Hostname(),
			Port:     cfg.ParsedURL.Port(),
		},
		Cookies:  []models.CookieInfo{},
		Findings: []models.Finding{},
	}

	client := NewHTTPClient(cfg)

	// 1. Follow the primary target URL to collect redirect chain, headers, and cookies.
	targetTrace, targetErr := TraceRedirects(ctx, client, cfg.TargetURL, cfg.MaxRedirects, cfg.UserAgent)
	report.Redirects.TargetChain = targetTrace.Chain
	report.Redirects.FinalURL = targetTrace.FinalURL
	report.Redirects.RedirectLoop = report.Redirects.RedirectLoop || targetTrace.RedirectLoop
	report.Redirects.LimitExceeded = report.Redirects.LimitExceeded || targetTrace.LimitExceeded
	report.Redirects.SchemeDowngrade = report.Redirects.SchemeDowngrade || targetTrace.SchemeDowngrade
	report.Target.FinalURL = targetTrace.FinalURL

	if targetErr != nil {
		report.Errors = append(report.Errors, models.ScanError{
			Component: "http-target",
			Target:    cfg.TargetURL,
			Message:   targetErr.Error(),
		})
	} else if targetTrace.FinalResponse != nil {
		finalParsed, _ := url.Parse(targetTrace.FinalURL)
		overHTTPS := finalParsed != nil && strings.ToLower(finalParsed.Scheme) == "https"
		report.HTTP = ExtractHTTPInfo(targetTrace.FinalResponse, targetTrace.FinalURL)
		report.Cookies = ParseCookies(targetTrace.FinalResponse, targetTrace.FinalURL, overHTTPS)
		if cfg.ParsedURL.Scheme == "http" {
			report.Target.HTTPAvailable = true
		}
		if overHTTPS {
			report.Target.HTTPSAvailable = true
		}
	}

	// 2. Check plain HTTP-to-HTTPS redirect behavior.
	httpCheckURL, shouldCheckHTTP := buildHTTPCheckURL(cfg.ParsedURL)
	if !shouldCheckHTTP {
		report.SkippedChecks = append(report.SkippedChecks, models.SkippedCheck{
			Component: "http-redirect-probe",
			Reason:    "Skipped default port 80 HTTP probe because target uses a non-standard HTTPS port",
		})
	} else if cfg.ParsedURL.Scheme == "http" {
		// We already traced the HTTP URL in step 1.
		report.Redirects.HTTPCheckedURL = cfg.TargetURL
		report.Redirects.HTTPChain = targetTrace.Chain
		report.Redirects.HTTPFinalURL = targetTrace.FinalURL
		if len(targetTrace.Chain) > 0 {
			report.Redirects.HTTPStatusCode = targetTrace.Chain[0].StatusCode
		}
		if targetErr == nil && targetTrace.FinalResponse != nil {
			report.Target.HTTPAvailable = true
			if fp, err := url.Parse(targetTrace.FinalURL); err == nil && strings.ToLower(fp.Scheme) == "https" {
				report.Redirects.HTTPRedirectsToHTTPS = true
			}
		}
	} else {
		report.Redirects.HTTPCheckedURL = httpCheckURL
		httpTrace, httpErr := TraceRedirects(ctx, client, httpCheckURL, cfg.MaxRedirects, cfg.UserAgent)
		report.Redirects.HTTPChain = httpTrace.Chain
		report.Redirects.HTTPFinalURL = httpTrace.FinalURL
		report.Redirects.RedirectLoop = report.Redirects.RedirectLoop || httpTrace.RedirectLoop
		report.Redirects.LimitExceeded = report.Redirects.LimitExceeded || httpTrace.LimitExceeded
		report.Redirects.SchemeDowngrade = report.Redirects.SchemeDowngrade || httpTrace.SchemeDowngrade
		if len(httpTrace.Chain) > 0 {
			report.Redirects.HTTPStatusCode = httpTrace.Chain[0].StatusCode
		}
		if httpErr != nil {
			report.Errors = append(report.Errors, models.ScanError{
				Component: "http-redirect-probe",
				Target:    httpCheckURL,
				Message:   httpErr.Error(),
			})
		} else {
			report.Target.HTTPAvailable = true
			if fp, err := url.Parse(httpTrace.FinalURL); err == nil && strings.ToLower(fp.Scheme) == "https" {
				report.Redirects.HTTPRedirectsToHTTPS = true
			}
		}
	}

	// 3. Inspect TLS on HTTPS target (or derived HTTPS URL).
	tlsURL, shouldCheckTLS := buildTLSCheckURL(cfg.ParsedURL, report.Redirects.FinalURL)
	if !shouldCheckTLS {
		report.SkippedChecks = append(report.SkippedChecks, models.SkippedCheck{
			Component: "tls-inspection",
			Reason:    "Skipped default port 443 TLS probe because target uses a non-standard HTTP port",
		})
	} else {
		tlsInfo := InspectTLS(ctx, tlsURL, cfg)
		report.TLS = tlsInfo
		if tlsInfo.Available {
			report.Target.HTTPSAvailable = true
		}
	}

	completed := time.Now().UTC()
	report.Metadata.CompletedAt = completed
	report.Metadata.DurationMs = completed.Sub(started).Milliseconds()
	return report
}

func buildHTTPCheckURL(u *url.URL) (string, bool) {
	if u.Scheme == "http" {
		return u.String(), true
	}
	// Only probe port 80 when the HTTPS target uses the standard port.
	port := u.Port()
	if port != "" && port != "443" {
		return "", false
	}
	clone := *u
	clone.Scheme = "http"
	clone.Host = u.Hostname()
	return clone.String(), true
}

func buildTLSCheckURL(input *url.URL, finalURL string) (string, bool) {
	// If the target redirected to HTTPS, always inspect that exact HTTPS origin.
	if finalURL != "" {
		if fp, err := url.Parse(finalURL); err == nil && strings.ToLower(fp.Scheme) == "https" {
			return fp.String(), true
		}
	}
	if input.Scheme == "https" {
		return input.String(), true
	}
	// Only probe default port 443 when the HTTP target uses standard port 80/empty.
	port := input.Port()
	if port != "" && port != "80" {
		return "", false
	}
	clone := *input
	clone.Scheme = "https"
	clone.Host = net.JoinHostPort(input.Hostname(), "443")
	return clone.String(), true
}
