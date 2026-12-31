package reporter

import (
	"fmt"
	"io"
	"strings"

	"github.com/gosentinel/gosentinel/internal/models"
)

// TerminalOptions controls how terminal reports are formatted.
type TerminalOptions struct {
	NoColor bool
}

// ANSI color escape codes.
const (
	colorReset  = "\033[0m"
	colorBold   = "\033[1m"
	colorDim    = "\033[2m"
	colorRed    = "\033[31m"
	colorGreen  = "\033[32m"
	colorYellow = "\033[33m"
	colorCyan   = "\033[36m"
	colorGray   = "\033[90m"
)

// WriteTerminal prints a human-readable security assessment summary to w.
func WriteTerminal(w io.Writer, report *models.ScanReport, opts TerminalOptions) error {
	if report == nil {
		return fmt.Errorf("cannot write nil scan report")
	}

	c := colorizer{disabled: opts.NoColor}
	line := strings.Repeat("=", 72)
	subline := strings.Repeat("-", 72)

	fmt.Fprintf(w, "\n%s\n", c.paint(colorBold, line))
	fmt.Fprintf(w, "%s\n", c.paint(colorBold+colorCyan, "  GoSentinel - HTTP Security & TLS Configuration Audit Report"))
	fmt.Fprintf(w, "%s\n\n", c.paint(colorBold, line))

	// Scan metadata & target summary
	fmt.Fprintf(w, "%s\n", c.paint(colorBold, "SCAN OVERVIEW"))
	fmt.Fprintf(w, "  Target URL       : %s\n", report.Target.InputURL)
	if report.Target.FinalURL != "" {
		fmt.Fprintf(w, "  Final URL        : %s\n", report.Target.FinalURL)
	}
	fmt.Fprintf(w, "  Started (UTC)    : %s\n", report.Metadata.StartedAt.Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(w, "  Completed (UTC)  : %s\n", report.Metadata.CompletedAt.Format("2006-01-02 15:04:05 UTC"))
	fmt.Fprintf(w, "  Duration         : %d ms\n", report.Metadata.DurationMs)
	if report.HTTP.StatusCode > 0 {
		fmt.Fprintf(w, "  HTTP Status      : %s (%s)\n", report.HTTP.StatusText, report.HTTP.Protocol)
	} else {
		fmt.Fprintf(w, "  HTTP Status      : Not retrieved\n")
	}
	fmt.Fprintf(w, "  HTTPS Available  : %s\n", boolBadge(c, report.Target.HTTPSAvailable))
	fmt.Fprintf(w, "  HTTP->HTTPS Redir: %s\n", redirectSummary(c, report.Redirects))
	fmt.Fprintf(w, "  Tool Version     : %s %s (schema v%s)\n\n",
		report.Metadata.ToolName, report.Metadata.ToolVersion, report.SchemaVersion)

	// Redirect chain
	if len(report.Redirects.TargetChain) > 1 {
		fmt.Fprintf(w, "%s\n", c.paint(colorBold, "REDIRECT CHAIN (TARGET)"))
		for i, hop := range report.Redirects.TargetChain {
			if hop.Location != "" {
				fmt.Fprintf(w, "  %d. [%d] %s -> %s\n", i+1, hop.StatusCode, hop.URL, hop.Location)
			} else {
				fmt.Fprintf(w, "  %d. [%d] %s (final)\n", i+1, hop.StatusCode, hop.URL)
			}
		}
		fmt.Fprintln(w)
	}

	// TLS & Certificate Summary
	if report.TLS.Checked {
		fmt.Fprintf(w, "%s\n", c.paint(colorBold, "TLS & CERTIFICATE SUMMARY (OBSERVED)"))
		if !report.TLS.Available {
			fmt.Fprintf(w, "  Status           : %s\n", c.paint(colorRed, "Unavailable"))
			if report.TLS.VerificationError != "" {
				fmt.Fprintf(w, "  Error            : %s\n", report.TLS.VerificationError)
			}
		} else {
			fmt.Fprintf(w, "  Endpoint         : %s\n", report.TLS.CheckedURL)
			fmt.Fprintf(w, "  Observed Protocol: %s\n", valueOrNA(report.TLS.ObservedProtocol))
			cipherLabel := valueOrNA(report.TLS.ObservedCipherSuite)
			if report.TLS.CipherInsecure {
				cipherLabel += " " + c.paint(colorYellow, "(insecure)")
			}
			fmt.Fprintf(w, "  Observed Cipher  : %s\n", cipherLabel)
			fmt.Fprintf(w, "  Chain Verified   : %s\n", boolBadge(c, report.TLS.ChainVerified))
			fmt.Fprintf(w, "  Hostname Valid   : %s\n", boolBadge(c, report.TLS.HostnameValid))
			if report.TLS.InspectionMode != "" {
				fmt.Fprintf(w, "  Inspection Mode  : %s\n", report.TLS.InspectionMode)
			}
			if report.TLS.VerificationError != "" {
				fmt.Fprintf(w, "  Verify Error     : %s\n", c.paint(colorRed, report.TLS.VerificationError))
			}
			if cert := report.TLS.Certificate; cert != nil {
				fmt.Fprintf(w, "  Subject          : %s\n", cert.Subject)
				fmt.Fprintf(w, "  Issuer           : %s\n", cert.Issuer)
				fmt.Fprintf(w, "  Valid From       : %s\n", cert.NotBefore.Format("2006-01-02 15:04:05 UTC"))
				fmt.Fprintf(w, "  Valid Until      : %s (%d days remaining)\n",
					cert.NotAfter.Format("2006-01-02 15:04:05 UTC"), cert.DaysRemaining)
				fmt.Fprintf(w, "  Key / Signature  : %s (%d bits) / %s\n",
					cert.PublicKeyAlgorithm, cert.PublicKeyBits, cert.SignatureAlgorithm)
			}
			if len(report.TLS.NotTested) > 0 {
				fmt.Fprintf(w, "  %s\n", c.paint(colorDim, "Not tested by single passive handshake:"))
				for _, nt := range report.TLS.NotTested {
					fmt.Fprintf(w, "    - %s\n", c.paint(colorGray, nt))
				}
			}
		}
		fmt.Fprintln(w)
	}

	// Cookie summary (values are never displayed)
	if len(report.Cookies) > 0 {
		fmt.Fprintf(w, "%s\n", c.paint(colorBold, "COOKIES OBSERVED (VALUES REDACTED)"))
		for _, ck := range report.Cookies {
			ss := "omitted"
			if ck.SameSiteExplicit {
				ss = ck.SameSite
			}
			kind := "session"
			if !ck.SessionCookie {
				kind = "persistent"
			}
			fmt.Fprintf(w, "  - %-24s Secure=%-5t HttpOnly=%-5t SameSite=%-8s (%s)\n",
				ck.Name, ck.Secure, ck.HttpOnly, ss, kind)
		}
		fmt.Fprintln(w)
	}

	// Severity summary
	s := report.Summary
	fmt.Fprintf(w, "%s\n", c.paint(colorBold, "FINDINGS SUMMARY"))
	fmt.Fprintf(w, "  Total: %d  |  %s: %d  |  %s: %d  |  %s: %d  |  %s: %d  |  %s: %d\n\n",
		s.Total,
		c.paint(colorRed+colorBold, "Critical"), s.Critical,
		c.paint(colorRed, "High"), s.High,
		c.paint(colorYellow, "Medium"), s.Medium,
		c.paint(colorCyan, "Low"), s.Low,
		c.paint(colorGray, "Info"), s.Informational,
	)

	// Findings grouped by severity
	order := []models.Severity{
		models.SeverityCritical,
		models.SeverityHigh,
		models.SeverityMedium,
		models.SeverityLow,
		models.SeverityInformational,
	}

	if len(report.Findings) == 0 {
		fmt.Fprintf(w, "  %s\n\n", c.paint(colorGreen, "No findings were generated for the checks that completed."))
	} else {
		fmt.Fprintf(w, "%s\n", c.paint(colorBold, "DETAILED FINDINGS"))
		for _, sev := range order {
			group := filterBySeverity(report.Findings, sev)
			if len(group) == 0 {
				continue
			}
			fmt.Fprintf(w, "\n%s\n", c.paint(colorBold+severityColor(sev), fmt.Sprintf("[%s] (%d)", strings.ToUpper(string(sev)), len(group))))
			fmt.Fprintf(w, "%s\n", subline)
			for _, f := range group {
				fmt.Fprintf(w, "  %s %s (%s | %s)\n",
					c.paint(colorBold, f.ID),
					c.paint(colorBold, f.Title),
					f.RuleID,
					f.Category,
				)
				fmt.Fprintf(w, "    URL         : %s\n", f.AffectedURL)
				fmt.Fprintf(w, "    Confidence  : %s\n", f.Confidence)
				fmt.Fprintf(w, "    Description : %s\n", f.Description)
				fmt.Fprintf(w, "    Evidence    : %s\n", f.Evidence)
				fmt.Fprintf(w, "    Impact      : %s\n", f.Impact)
				fmt.Fprintf(w, "    Remediation : %s\n", f.Remediation)
				if len(f.References) > 0 {
					fmt.Fprintf(w, "    References  : %s\n", strings.Join(f.References, ", "))
				}
				fmt.Fprintln(w)
			}
		}
	}

	// Errors & skipped checks
	if len(report.Errors) > 0 {
		fmt.Fprintf(w, "%s\n", c.paint(colorBold+colorYellow, "SCAN ERRORS"))
		for _, e := range report.Errors {
			fmt.Fprintf(w, "  - [%s] %s: %s\n", e.Component, e.Target, e.Message)
		}
		fmt.Fprintln(w)
	}
	if len(report.SkippedChecks) > 0 {
		fmt.Fprintf(w, "%s\n", c.paint(colorBold, "SKIPPED CHECKS"))
		for _, sc := range report.SkippedChecks {
			fmt.Fprintf(w, "  - [%s] %s\n", sc.Component, sc.Reason)
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "%s\n", c.paint(colorDim, "Note: GoSentinel is a passive configuration auditor, not a penetration test."))
	fmt.Fprintf(w, "%s\n", c.paint(colorBold, line))
	return nil
}

func filterBySeverity(findings []models.Finding, sev models.Severity) []models.Finding {
	var out []models.Finding
	for _, f := range findings {
		if f.Severity == sev {
			out = append(out, f)
		}
	}
	return out
}

func severityColor(sev models.Severity) string {
	switch sev {
	case models.SeverityCritical:
		return colorRed + colorBold
	case models.SeverityHigh:
		return colorRed
	case models.SeverityMedium:
		return colorYellow
	case models.SeverityLow:
		return colorCyan
	default:
		return colorGray
	}
}

func boolBadge(c colorizer, v bool) string {
	if v {
		return c.paint(colorGreen, "Yes")
	}
	return c.paint(colorRed, "No")
}

func redirectSummary(c colorizer, r models.RedirectInfo) string {
	if r.HTTPCheckedURL == "" {
		return c.paint(colorGray, "Not checked")
	}
	if r.HTTPStatusCode == 0 {
		return c.paint(colorGray, "HTTP unreachable")
	}
	if r.HTTPRedirectsToHTTPS {
		return c.paint(colorGreen, fmt.Sprintf("Yes (%d -> %s)", r.HTTPStatusCode, r.HTTPFinalURL))
	}
	return c.paint(colorYellow, fmt.Sprintf("No (%d -> %s)", r.HTTPStatusCode, r.HTTPFinalURL))
}

func valueOrNA(v string) string {
	if strings.TrimSpace(v) == "" {
		return "N/A"
	}
	return v
}

type colorizer struct {
	disabled bool
}

func (c colorizer) paint(code, text string) string {
	if c.disabled {
		return text
	}
	return code + text + colorReset
}
