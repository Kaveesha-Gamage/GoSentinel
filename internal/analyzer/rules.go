package analyzer

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/gosentinel/gosentinel/internal/models"
)

const minRecommendedHSTSMaxAge = 15552000 // 180 days in seconds
const maxRecommendedCookieAge = 31536000  // 365 days in seconds

func evaluateHeaders(report *models.ScanReport) []models.Finding {
	// Skip header rules when no HTTP response was received.
	if report.HTTP.StatusCode == 0 {
		return nil
	}

	affectedURL := report.HTTP.InspectedURL
	if affectedURL == "" {
		affectedURL = report.Target.FinalURL
	}
	if affectedURL == "" {
		affectedURL = report.Target.InputURL
	}

	isHTTPS := false
	if parsed, err := url.Parse(affectedURL); err == nil {
		isHTTPS = strings.ToLower(parsed.Scheme) == "https"
	}

	h := report.HTTP.SecurityHeaders
	var findings []models.Finding

	// 1. Strict-Transport-Security (HSTS)
	if isHTTPS {
		if !h.StrictTransportSecurity.Present {
			findings = append(findings, models.Finding{
				RuleID:      "GS-HDR-001",
				Title:       "Missing Strict-Transport-Security (HSTS) Header",
				Category:    models.CategoryHeaders,
				Severity:    models.SeverityMedium,
				Description: "The HTTPS response does not include a Strict-Transport-Security header.",
				Evidence:    "Header 'Strict-Transport-Security' was absent from the HTTPS response.",
				Impact:      "Returning visitors could be exposed to SSL-stripping or accidental plaintext HTTP requests on untrusted networks.",
				Remediation: "Add 'Strict-Transport-Security: max-age=31536000; includeSubDomains' on HTTPS responses after confirming all subdomains support HTTPS.",
				AffectedURL: affectedURL,
				Confidence:  models.ConfidenceHigh,
				References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security", "https://owasp.org/www-project-secure-headers/"},
			})
		} else {
			maxAge, hasMaxAge, hasIncludeSub := parseHSTS(h.StrictTransportSecurity.Value)
			if !hasMaxAge || maxAge <= 0 {
				findings = append(findings, models.Finding{
					RuleID:      "GS-HDR-002",
					Title:       "Invalid or Disabled HSTS max-age Directive",
					Category:    models.CategoryHeaders,
					Severity:    models.SeverityMedium,
					Description: "The Strict-Transport-Security header is present but lacks a positive max-age directive.",
					Evidence:    fmt.Sprintf("Strict-Transport-Security: %s", h.StrictTransportSecurity.Value),
					Impact:      "Browsers will not enforce HTTPS pinning for future visits.",
					Remediation: "Set a positive max-age of at least 180 days (15552000 seconds), ideally 31536000 seconds (1 year).",
					AffectedURL: affectedURL,
					Confidence:  models.ConfidenceHigh,
					References:  []string{"https://datatracker.ietf.org/doc/html/rfc6797"},
				})
			} else if maxAge < minRecommendedHSTSMaxAge {
				findings = append(findings, models.Finding{
					RuleID:      "GS-HDR-002",
					Title:       "Short HSTS max-age Value",
					Category:    models.CategoryHeaders,
					Severity:    models.SeverityLow,
					Description: "The HSTS max-age value is below the commonly recommended minimum of 180 days.",
					Evidence:    fmt.Sprintf("Strict-Transport-Security: %s (max-age=%d seconds)", h.StrictTransportSecurity.Value, maxAge),
					Impact:      "A short max-age reduces the protection window during which browsers force HTTPS.",
					Remediation: "Increase max-age to at least 15552000 seconds (180 days); 31536000 seconds (1 year) is widely recommended once tested.",
					AffectedURL: affectedURL,
					Confidence:  models.ConfidenceHigh,
					References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security"},
				})
			}
			if hasMaxAge && maxAge > 0 && !hasIncludeSub {
				findings = append(findings, models.Finding{
					RuleID:      "GS-HDR-002",
					Title:       "HSTS Missing includeSubDomains Directive",
					Category:    models.CategoryHeaders,
					Severity:    models.SeverityInformational,
					Description: "The HSTS header does not include the 'includeSubDomains' directive.",
					Evidence:    fmt.Sprintf("Strict-Transport-Security: %s", h.StrictTransportSecurity.Value),
					Impact:      "Subdomains without their own HSTS policy may remain accessible over plaintext HTTP.",
					Remediation: "If every subdomain supports valid HTTPS, append '; includeSubDomains' to the HSTS header.",
					AffectedURL: affectedURL,
					Confidence:  models.ConfidenceHigh,
					References:  []string{"https://hstspreload.org/"},
				})
			}
		}
	}

	// 2. Content-Security-Policy (CSP)
	hasCSPFrameAncestors := false
	if !h.ContentSecurityPolicy.Present {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-003",
			Title:       "Missing Content-Security-Policy (CSP) Header",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityMedium,
			Description: "The HTTP response does not define a Content-Security-Policy header.",
			Evidence:    "Header 'Content-Security-Policy' was absent from the response.",
			Impact:      "Without CSP defense-in-depth, successful cross-site scripting (XSS) or data injection flaws are easier to exploit.",
			Remediation: "Deploy a Content-Security-Policy tailored to the application (start with Content-Security-Policy-Report-Only to avoid breaking legitimate resources).",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP", "https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"},
		})
	} else {
		directives := parseCSP(h.ContentSecurityPolicy.Value)
		if _, ok := directives["frame-ancestors"]; ok {
			hasCSPFrameAncestors = true
		}
		findings = append(findings, evaluateCSPDirectives(directives, h.ContentSecurityPolicy.Value, affectedURL, isHTTPS)...)
	}

	// 3. X-Content-Type-Options
	if !h.XContentTypeOptions.Present {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-005",
			Title:       "Missing X-Content-Type-Options Header",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityLow,
			Description: "The response omits the X-Content-Type-Options header.",
			Evidence:    "Header 'X-Content-Type-Options' was absent from the response.",
			Impact:      "Older or permissive browsers may attempt MIME-type sniffing on ambiguous responses.",
			Remediation: "Set 'X-Content-Type-Options: nosniff' on HTTP responses.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"},
		})
	} else if !strings.EqualFold(strings.TrimSpace(h.XContentTypeOptions.Value), "nosniff") {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-005",
			Title:       "Unexpected X-Content-Type-Options Value",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityLow,
			Description: "The X-Content-Type-Options header is present but not set to 'nosniff'.",
			Evidence:    fmt.Sprintf("X-Content-Type-Options: %s", h.XContentTypeOptions.Value),
			Impact:      "Browsers ignore unrecognized values, leaving MIME-sniffing protections disabled.",
			Remediation: "Set 'X-Content-Type-Options: nosniff'.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options"},
		})
	}

	// 4. X-Frame-Options (context-aware: CSP frame-ancestors supersedes it)
	if !h.XFrameOptions.Present && !hasCSPFrameAncestors {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-006",
			Title:       "Missing Clickjacking Protection (X-Frame-Options / frame-ancestors)",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityLow,
			Description: "Neither X-Frame-Options nor a CSP frame-ancestors directive was observed.",
			Evidence:    "Headers 'X-Frame-Options' and CSP 'frame-ancestors' were both absent.",
			Impact:      "If the page hosts interactive authenticated actions, an attacker could attempt to embed it in an invisible iframe (clickjacking).",
			Remediation: "Set 'X-Frame-Options: DENY' (or 'SAMEORIGIN') and/or define CSP \"frame-ancestors 'none'\" (or \"'self'\").",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options", "https://owasp.org/www-community/attacks/Clickjacking"},
		})
	} else if h.XFrameOptions.Present {
		upper := strings.ToUpper(strings.TrimSpace(h.XFrameOptions.Value))
		if upper != "DENY" && upper != "SAMEORIGIN" {
			findings = append(findings, models.Finding{
				RuleID:      "GS-HDR-006",
				Title:       "Weak or Deprecated X-Frame-Options Value",
				Category:    models.CategoryHeaders,
				Severity:    models.SeverityLow,
				Description: "The X-Frame-Options value is neither DENY nor SAMEORIGIN (ALLOW-FROM is obsolete in modern browsers).",
				Evidence:    fmt.Sprintf("X-Frame-Options: %s", h.XFrameOptions.Value),
				Impact:      "Unsupported directives are ignored by modern browsers, weakening clickjacking protection.",
				Remediation: "Use 'X-Frame-Options: DENY' or 'SAMEORIGIN', and use CSP 'frame-ancestors' when specific origins must embed the page.",
				AffectedURL: affectedURL,
				Confidence:  models.ConfidenceMedium,
				References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options"},
			})
		}
	}

	// 5. Referrer-Policy
	if !h.ReferrerPolicy.Present {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-007",
			Title:       "Missing Referrer-Policy Header",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityLow,
			Description: "The response does not specify a Referrer-Policy header.",
			Evidence:    "Header 'Referrer-Policy' was absent from the response.",
			Impact:      "Browser defaults apply (typically strict-origin-when-cross-origin), though explicitly configuring Referrer-Policy ensures predictable referrer handling.",
			Remediation: "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer' depending on application needs.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"},
		})
	} else {
		rp := strings.ToLower(strings.TrimSpace(h.ReferrerPolicy.Value))
		if strings.Contains(rp, "unsafe-url") {
			findings = append(findings, models.Finding{
				RuleID:      "GS-HDR-007",
				Title:       "Permissive Referrer-Policy (unsafe-url)",
				Category:    models.CategoryHeaders,
				Severity:    models.SeverityLow,
				Description: "The Referrer-Policy allows sending full URLs (including paths and query strings) on cross-origin requests.",
				Evidence:    fmt.Sprintf("Referrer-Policy: %s", h.ReferrerPolicy.Value),
				Impact:      "Sensitive identifiers in URL paths or query parameters may leak to third-party origins.",
				Remediation: "Replace 'unsafe-url' with 'strict-origin-when-cross-origin' or 'no-referrer'.",
				AffectedURL: affectedURL,
				Confidence:  models.ConfidenceHigh,
				References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy"},
			})
		}
	}

	// 6. Permissions-Policy
	if !h.PermissionsPolicy.Present {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-008",
			Title:       "Missing Permissions-Policy Header",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityInformational,
			Description: "The response does not include a Permissions-Policy header to restrict browser features.",
			Evidence:    "Header 'Permissions-Policy' was absent from the response.",
			Impact:      "Browser APIs such as camera, microphone, and geolocation remain governed solely by browser defaults.",
			Remediation: "Add a Permissions-Policy disabling unused browser features, e.g. 'Permissions-Policy: camera=(), microphone=(), geolocation=()'.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Permissions-Policy"},
		})
	}

	// 7. Cross-Origin-Opener-Policy (COOP)
	if !h.CrossOriginOpenerPolicy.Present {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-009",
			Title:       "Missing Cross-Origin-Opener-Policy (COOP) Header",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityInformational,
			Description: "The response does not set Cross-Origin-Opener-Policy.",
			Evidence:    "Header 'Cross-Origin-Opener-Policy' was absent from the response.",
			Impact:      "Without COOP, cross-origin windows may share a browsing context group unless isolated by the browser.",
			Remediation: "Consider 'Cross-Origin-Opener-Policy: same-origin' (or 'same-origin-allow-popups' if OAuth popups are used).",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Opener-Policy"},
		})
	}

	// 8. Cross-Origin-Resource-Policy (CORP)
	if !h.CrossOriginResourcePol.Present {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-010",
			Title:       "Missing Cross-Origin-Resource-Policy (CORP) Header",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityInformational,
			Description: "The response does not set Cross-Origin-Resource-Policy.",
			Evidence:    "Header 'Cross-Origin-Resource-Policy' was absent from the response.",
			Impact:      "Resources may be embedded or read across origins in ways not strictly needed by the site.",
			Remediation: "Consider setting 'Cross-Origin-Resource-Policy: same-origin' or 'same-site' for resources not intended for cross-origin embedding.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Resource-Policy"},
		})
	}

	// 9. Cross-Origin-Embedder-Policy (COEP)
	if !h.CrossOriginEmbedderPol.Present {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-011",
			Title:       "Missing Cross-Origin-Embedder-Policy (COEP) Header",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityInformational,
			Description: "The response does not set Cross-Origin-Embedder-Policy.",
			Evidence:    "Header 'Cross-Origin-Embedder-Policy' was absent from the response.",
			Impact:      "Cross-origin isolation (required for APIs like SharedArrayBuffer and extra Spectre mitigation) is not enabled.",
			Remediation: "If cross-origin isolation is desired and third-party assets send CORS/CORP headers, consider 'Cross-Origin-Embedder-Policy: require-corp'. Test carefully before enabling.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceMedium,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Cross-Origin-Embedder-Policy"},
		})
	}

	return findings
}

func evaluateCSPDirectives(directives map[string][]string, rawCSP, affectedURL string, isHTTPS bool) []models.Finding {
	var findings []models.Finding

	// Check script-src (or fallback default-src) for unsafe-inline / unsafe-eval / wildcard.
	scriptTokens, hasScript := directives["script-src"]
	effectiveScript := scriptTokens
	scriptSource := "script-src"
	if !hasScript {
		effectiveScript = directives["default-src"]
		scriptSource = "default-src"
	}

	if hasToken(effectiveScript, "'unsafe-inline'") {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-004",
			Title:       "CSP Allows 'unsafe-inline' Scripts",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityMedium,
			Description: fmt.Sprintf("The CSP %s directive permits 'unsafe-inline' execution.", scriptSource),
			Evidence:    fmt.Sprintf("Content-Security-Policy: %s", rawCSP),
			Impact:      "Allowing inline scripts significantly weakens CSP's ability to mitigate cross-site scripting (XSS).",
			Remediation: "Remove 'unsafe-inline' from script directives and migrate to cryptographic nonces or hashes.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Content_Security_Policy_Cheat_Sheet.html"},
		})
	}

	if hasToken(effectiveScript, "'unsafe-eval'") {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-004",
			Title:       "CSP Allows 'unsafe-eval'",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityMedium,
			Description: fmt.Sprintf("The CSP %s directive permits 'unsafe-eval'.", scriptSource),
			Evidence:    fmt.Sprintf("Content-Security-Policy: %s", rawCSP),
			Impact:      "Functions such as eval() and new Function() increase XSS exploitation flexibility.",
			Remediation: "Refactor code to avoid dynamic string-to-code evaluation and remove 'unsafe-eval' from CSP.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/script-src"},
		})
	}

	if hasToken(effectiveScript, "*") {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-004",
			Title:       "CSP Uses Wildcard '*' Source for Scripts",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityMedium,
			Description: fmt.Sprintf("The CSP %s directive contains a wildcard '*' allowing scripts from any origin.", scriptSource),
			Evidence:    fmt.Sprintf("Content-Security-Policy: %s", rawCSP),
			Impact:      "An overly broad wildcard weakens origin restrictions and makes CSP bypasses easier.",
			Remediation: "Replace '*' with explicit trusted origins or nonce/hash-based policies.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"},
		})
	}

	if _, hasDefault := directives["default-src"]; !hasDefault {
		findings = append(findings, models.Finding{
			RuleID:      "GS-HDR-004",
			Title:       "CSP Missing default-src Fallback Directive",
			Category:    models.CategoryHeaders,
			Severity:    models.SeverityLow,
			Description: "The Content-Security-Policy does not declare a 'default-src' fallback directive.",
			Evidence:    fmt.Sprintf("Content-Security-Policy: %s", rawCSP),
			Impact:      "Resource types not explicitly listed in other directives remain unrestricted.",
			Remediation: "Include a restrictive fallback such as \"default-src 'self'\" or \"default-src 'none'\".",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy/default-src"},
		})
	}

	if isHTTPS {
		for dirName, tokens := range directives {
			if hasToken(tokens, "http:") {
				findings = append(findings, models.Finding{
					RuleID:      "GS-HDR-004",
					Title:       "CSP Allows Insecure 'http:' Scheme on HTTPS Page",
					Category:    models.CategoryHeaders,
					Severity:    models.SeverityLow,
					Description: fmt.Sprintf("The CSP %s directive permits loading resources over plaintext http:.", dirName),
					Evidence:    fmt.Sprintf("Content-Security-Policy directive '%s' includes 'http:'", dirName),
					Impact:      "Permitting plaintext origins weakens transport security and can allow mixed content.",
					Remediation: "Restrict CSP sources to 'https:' and explicit HTTPS origins.",
					AffectedURL: affectedURL,
					Confidence:  models.ConfidenceHigh,
					References:  []string{"https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"},
				})
				break
			}
		}
	}

	return findings
}

func evaluateTLS(report *models.ScanReport) []models.Finding {
	tlsInfo := report.TLS
	if !tlsInfo.Checked {
		return nil
	}

	affectedURL := tlsInfo.CheckedURL
	if affectedURL == "" {
		affectedURL = report.Target.InputURL
	}

	var findings []models.Finding

	if !tlsInfo.Available {
		findings = append(findings, models.Finding{
			RuleID:      "GS-TLS-001",
			Title:       "HTTPS / TLS Unavailable",
			Category:    models.CategoryTLS,
			Severity:    models.SeverityHigh,
			Description: "GoSentinel could not establish a TLS connection to the HTTPS endpoint.",
			Evidence:    tlsInfo.VerificationError,
			Impact:      "Without HTTPS, traffic is exposed to eavesdropping and tampering on the network.",
			Remediation: "Enable HTTPS with a valid certificate issued by a trusted Certificate Authority.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceMedium,
			References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"},
		})
		return findings
	}

	// Certificate observations.
	specificTrustReason := false
	if cert := tlsInfo.Certificate; cert != nil {
		if cert.Expired {
			specificTrustReason = true
			findings = append(findings, models.Finding{
				RuleID:      "GS-TLS-002",
				Title:       "TLS Certificate Expired",
				Category:    models.CategoryTLS,
				Severity:    models.SeverityHigh,
				Description: "The server presented an expired TLS certificate.",
				Evidence:    fmt.Sprintf("Subject: %s; NotAfter: %s (%d days remaining)", cert.Subject, cert.NotAfter.Format("2006-01-02"), cert.DaysRemaining),
				Impact:      "Modern browsers block access with security warnings and users may be conditioned to bypass certificate errors.",
				Remediation: "Renew and deploy a valid certificate immediately, and automate renewals (e.g., via ACME).",
				AffectedURL: affectedURL,
				Confidence:  models.ConfidenceHigh,
				References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"},
			})
		} else if cert.NotYetValid {
			specificTrustReason = true
			findings = append(findings, models.Finding{
				RuleID:      "GS-TLS-003",
				Title:       "TLS Certificate Not Yet Valid",
				Category:    models.CategoryTLS,
				Severity:    models.SeverityHigh,
				Description: "The server's TLS certificate validity period starts in the future.",
				Evidence:    fmt.Sprintf("Subject: %s; NotBefore: %s", cert.Subject, cert.NotBefore.Format("2006-01-02")),
				Impact:      "Clients reject the certificate as invalid until its NotBefore date is reached.",
				Remediation: "Verify server clock synchronization (NTP) and deploy a certificate valid for the current date.",
				AffectedURL: affectedURL,
				Confidence:  models.ConfidenceHigh,
			})
		} else if cert.ExpiringSoon {
			sev := models.SeverityMedium
			if cert.DaysRemaining <= 7 {
				sev = models.SeverityHigh
			}
			findings = append(findings, models.Finding{
				RuleID:      "GS-TLS-004",
				Title:       "TLS Certificate Expiring Soon",
				Category:    models.CategoryTLS,
				Severity:    sev,
				Description: "The server's TLS certificate will expire within 30 days.",
				Evidence:    fmt.Sprintf("NotAfter: %s (%d days remaining)", cert.NotAfter.Format("2006-01-02"), cert.DaysRemaining),
				Impact:      "If not renewed in time, the site will experience outages and browser trust warnings.",
				Remediation: "Renew the certificate and monitor expiration dates automatically.",
				AffectedURL: affectedURL,
				Confidence:  models.ConfidenceHigh,
			})
		}

		// Weak signature algorithm or key size.
		sigLower := strings.ToLower(cert.SignatureAlgorithm)
		if strings.Contains(sigLower, "sha1") || strings.Contains(sigLower, "md5") {
			findings = append(findings, models.Finding{
				RuleID:      "GS-TLS-010",
				Title:       "Weak TLS Certificate Signature Algorithm",
				Category:    models.CategoryTLS,
				Severity:    models.SeverityHigh,
				Description: "The leaf certificate uses a deprecated cryptographic hash algorithm (MD5 or SHA-1).",
				Evidence:    fmt.Sprintf("SignatureAlgorithm: %s", cert.SignatureAlgorithm),
				Impact:      "Legacy hash algorithms are vulnerable to collision attacks and rejected by modern browsers.",
				Remediation: "Reissue the certificate using SHA-256 (or stronger) signature algorithms.",
				AffectedURL: affectedURL,
				Confidence:  models.ConfidenceHigh,
			})
		}
		if cert.PublicKeyAlgorithm == "RSA" && cert.PublicKeyBits > 0 && cert.PublicKeyBits < 2048 {
			findings = append(findings, models.Finding{
				RuleID:      "GS-TLS-010",
				Title:       "Weak RSA Certificate Key Size",
				Category:    models.CategoryTLS,
				Severity:    models.SeverityHigh,
				Description: "The TLS certificate uses an RSA public key smaller than 2048 bits.",
				Evidence:    fmt.Sprintf("PublicKeyAlgorithm: RSA (%d bits)", cert.PublicKeyBits),
				Impact:      "Short RSA keys offer reduced cryptographic strength and violate modern CA/browser baseline requirements.",
				Remediation: "Reissue the certificate with at least a 2048-bit RSA key or P-256 ECDSA key.",
				AffectedURL: affectedURL,
				Confidence:  models.ConfidenceHigh,
			})
		}
	}

	if tlsInfo.Certificate != nil && !tlsInfo.HostnameValid {
		specificTrustReason = true
		findings = append(findings, models.Finding{
			RuleID:      "GS-TLS-005",
			Title:       "TLS Certificate Hostname Mismatch",
			Category:    models.CategoryTLS,
			Severity:    models.SeverityHigh,
			Description: "The certificate's Subject Alternative Names do not match the requested hostname.",
			Evidence:    fmt.Sprintf("Checked URL: %s; DNSNames: %v; IPs: %v", affectedURL, tlsInfo.Certificate.DNSNames, tlsInfo.Certificate.IPAddresses),
			Impact:      "Browsers reject the connection as untrusted because the server identity cannot be verified.",
			Remediation: "Install a certificate whose Subject Alternative Name (SAN) covers the target hostname.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
		})
	}

	if tlsInfo.SelfSigned {
		specificTrustReason = true
		findings = append(findings, models.Finding{
			RuleID:      "GS-TLS-006",
			Title:       "Self-Signed TLS Certificate Observed",
			Category:    models.CategoryTLS,
			Severity:    models.SeverityHigh,
			Description: "The server presented a self-signed certificate that is not issued by a publicly trusted Certificate Authority.",
			Evidence:    fmt.Sprintf("Issuer equals Subject and verified itself. Error: %s", tlsInfo.VerificationError),
			Impact:      "Clients cannot verify the server's identity, leaving connections exposed to interception.",
			Remediation: "Deploy a certificate signed by a trusted Certificate Authority (such as Let's Encrypt or your organization's managed PKI).",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
		})
	}

	if !tlsInfo.ChainVerified && !specificTrustReason {
		findings = append(findings, models.Finding{
			RuleID:      "GS-TLS-007",
			Title:       "TLS Certificate Chain Verification Failed",
			Category:    models.CategoryTLS,
			Severity:    models.SeverityHigh,
			Description: "GoSentinel could not verify the server's certificate chain against trusted root authorities.",
			Evidence:    tlsInfo.VerificationError,
			Impact:      "Clients may fail to connect or display untrusted-connection warnings due to missing intermediates or an untrusted issuer.",
			Remediation: "Ensure the full certificate chain (including intermediate CA certificates) is installed and issued by a trusted CA.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
		})
	}

	// Observed protocol version (strictly based on single negotiated handshake).
	if tlsInfo.ObservedProtocol == "TLS 1.0" || tlsInfo.ObservedProtocol == "TLS 1.1" {
		findings = append(findings, models.Finding{
			RuleID:      "GS-TLS-008",
			Title:       "Deprecated TLS Protocol Version Negotiated",
			Category:    models.CategoryTLS,
			Severity:    models.SeverityHigh,
			Description: "The passive handshake negotiated a deprecated TLS protocol version (RFC 8996). Note: other versions were not actively enumerated.",
			Evidence:    fmt.Sprintf("Observed protocol: %s", tlsInfo.ObservedProtocol),
			Impact:      "TLS 1.0 and 1.1 lack modern cryptographic protections and are deprecated by major browsers and standards.",
			Remediation: "Configure the server to disable TLS 1.0 and TLS 1.1 and support TLS 1.2 and TLS 1.3 only.",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://datatracker.ietf.org/doc/html/rfc8996"},
		})
	}

	if tlsInfo.CipherInsecure {
		findings = append(findings, models.Finding{
			RuleID:      "GS-TLS-009",
			Title:       "Legacy/Insecure TLS Cipher Suite Negotiated",
			Category:    models.CategoryTLS,
			Severity:    models.SeverityMedium,
			Description: "The negotiated cipher suite is classified as insecure by Go's crypto/tls package. Note: only the single negotiated cipher was observed.",
			Evidence:    fmt.Sprintf("Observed cipher suite: %s (%s)", tlsInfo.ObservedCipherSuite, tlsInfo.ObservedProtocol),
			Impact:      "Legacy cipher suites may lack forward secrecy or use deprecated CBC/3DES/RC4 constructions.",
			Remediation: "Prefer modern AEAD cipher suites with ECDHE forward secrecy (TLS 1.3 defaults or TLS 1.2 GCM/ChaCha20-Poly1305).",
			AffectedURL: affectedURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"},
		})
	}

	return findings
}

func evaluateCookies(report *models.ScanReport) []models.Finding {
	var findings []models.Finding

	for _, c := range report.Cookies {
		label := "cookie"
		if c.LikelySensitive {
			label = "likely sensitive/session cookie"
		}

		// 1. Secure attribute
		if !c.Secure {
			sev := models.SeverityLow
			if c.ReturnedOverHTTPS || c.LikelySensitive {
				sev = models.SeverityMedium
			}
			findings = append(findings, models.Finding{
				RuleID:      "GS-CKI-001",
				Title:       fmt.Sprintf("Cookie %q Missing Secure Attribute", c.Name),
				Category:    models.CategoryCookies,
				Severity:    sev,
				Description: fmt.Sprintf("The %s %q does not set the Secure attribute. Actual risk depends on what the cookie stores.", label, c.Name),
				Evidence:    fmt.Sprintf("Set-Cookie %q: Secure=false (value redacted; returned over HTTPS: %t)", c.Name, c.ReturnedOverHTTPS),
				Impact:      "Without Secure, browsers may transmit the cookie over unencrypted HTTP requests, risking interception on hostile networks.",
				Remediation: "Set the 'Secure' attribute on all cookies carrying session or sensitive state, and serve them exclusively over HTTPS.",
				AffectedURL: c.AffectedURL,
				Confidence:  models.ConfidenceHigh,
				References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Cookies", "https://owasp.org/www-community/controls/SecureCookieAttribute"},
			})
		}

		// 2. HttpOnly attribute
		if !c.HttpOnly {
			sev := models.SeverityLow
			if c.LikelySensitive {
				sev = models.SeverityMedium
			}
			findings = append(findings, models.Finding{
				RuleID:      "GS-CKI-002",
				Title:       fmt.Sprintf("Cookie %q Missing HttpOnly Attribute", c.Name),
				Category:    models.CategoryCookies,
				Severity:    sev,
				Description: fmt.Sprintf("The %s %q does not set the HttpOnly attribute. Some cookies (such as client-side preferences or double-submit CSRF tokens) intentionally omit HttpOnly.", label, c.Name),
				Evidence:    fmt.Sprintf("Set-Cookie %q: HttpOnly=false (value redacted)", c.Name),
				Impact:      "Client-side JavaScript can read the cookie via document.cookie, increasing session-theft impact if an XSS vulnerability exists.",
				Remediation: "Add the 'HttpOnly' attribute if the cookie does not need to be accessed by browser JavaScript.",
				AffectedURL: c.AffectedURL,
				Confidence:  models.ConfidenceMedium,
				References:  []string{"https://owasp.org/www-community/HttpOnly"},
			})
		}

		// 3. SameSite attribute
		if !c.SameSiteExplicit {
			sev := models.SeverityInformational
			if c.LikelySensitive {
				sev = models.SeverityLow
			}
			findings = append(findings, models.Finding{
				RuleID:      "GS-CKI-003",
				Title:       fmt.Sprintf("Cookie %q Missing Explicit SameSite Attribute", c.Name),
				Category:    models.CategoryCookies,
				Severity:    sev,
				Description: fmt.Sprintf("The %s %q omits the SameSite attribute. Modern browsers default to Lax, but explicit declaration prevents ambiguity.", label, c.Name),
				Evidence:    fmt.Sprintf("Set-Cookie %q: SameSite not set (value redacted)", c.Name),
				Impact:      "Reliance on browser defaults can cause inconsistent cross-site cookie behavior and CSRF defense across older clients.",
				Remediation: "Explicitly set 'SameSite=Lax' or 'SameSite=Strict' (use 'SameSite=None; Secure' only when cross-site requests are intentionally required).",
				AffectedURL: c.AffectedURL,
				Confidence:  models.ConfidenceHigh,
				References:  []string{"https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value"},
			})
		} else if c.SameSite == "None" && !c.Secure {
			findings = append(findings, models.Finding{
				RuleID:      "GS-CKI-004",
				Title:       fmt.Sprintf("Cookie %q Sets SameSite=None Without Secure", c.Name),
				Category:    models.CategoryCookies,
				Severity:    models.SeverityMedium,
				Description: fmt.Sprintf("Cookie %q specifies SameSite=None without the Secure attribute.", c.Name),
				Evidence:    fmt.Sprintf("Set-Cookie %q: SameSite=None; Secure=false (value redacted)", c.Name),
				Impact:      "Modern browsers reject SameSite=None cookies unless Secure is also set, and cross-site transmission over HTTP exposes the cookie.",
				Remediation: "Add the 'Secure' attribute alongside 'SameSite=None', or switch to 'SameSite=Lax'/'Strict'.",
				AffectedURL: c.AffectedURL,
				Confidence:  models.ConfidenceHigh,
			})
		} else if c.SameSite != "Strict" && c.SameSite != "Lax" && c.SameSite != "None" {
			findings = append(findings, models.Finding{
				RuleID:      "GS-CKI-005",
				Title:       fmt.Sprintf("Cookie %q Has Invalid SameSite Value", c.Name),
				Category:    models.CategoryCookies,
				Severity:    models.SeverityLow,
				Description: fmt.Sprintf("Cookie %q uses an unrecognized SameSite attribute value.", c.Name),
				Evidence:    fmt.Sprintf("Set-Cookie %q: SameSite=%s (value redacted)", c.Name, c.SameSite),
				Impact:      "Browsers may ignore invalid SameSite values and fall back to default behavior.",
				Remediation: "Set SameSite to one of 'Strict', 'Lax', or 'None' (with 'Secure').",
				AffectedURL: c.AffectedURL,
				Confidence:  models.ConfidenceHigh,
			})
		}

		// 4. Long-lived persistent sensitive cookie
		if c.LikelySensitive && c.HasMaxAge && c.MaxAge > maxRecommendedCookieAge {
			findings = append(findings, models.Finding{
				RuleID:      "GS-CKI-006",
				Title:       fmt.Sprintf("Likely Sensitive Cookie %q Has Very Long Lifetime", c.Name),
				Category:    models.CategoryCookies,
				Severity:    models.SeverityInformational,
				Description: fmt.Sprintf("Cookie %q has a Max-Age exceeding 365 days.", c.Name),
				Evidence:    fmt.Sprintf("Set-Cookie %q: Max-Age=%d seconds (value redacted)", c.Name, c.MaxAge),
				Impact:      "Long-lived session or auth cookies widen the window of exposure if leaked or stored on shared devices.",
				Remediation: "Review whether this cookie needs a multi-year lifetime; shorten Max-Age or use a session cookie where appropriate.",
				AffectedURL: c.AffectedURL,
				Confidence:  models.ConfidenceLow,
			})
		}
	}

	return findings
}

func evaluateRedirects(report *models.ScanReport) []models.Finding {
	r := report.Redirects
	var findings []models.Finding

	if r.SchemeDowngrade {
		findings = append(findings, models.Finding{
			RuleID:      "GS-RED-002",
			Title:       "HTTPS-to-HTTP Redirect Downgrade Detected",
			Category:    models.CategoryRedirects,
			Severity:    models.SeverityHigh,
			Description: "A redirect hop downgraded an encrypted HTTPS URL back to plaintext HTTP.",
			Evidence:    formatChainEvidence(r.TargetChain, r.HTTPChain),
			Impact:      "Downgrading to HTTP exposes subsequent requests, headers, and cookies to eavesdropping and modification.",
			Remediation: "Update server/application redirect rules so HTTPS origins always redirect to HTTPS URLs.",
			AffectedURL: report.Target.InputURL,
			Confidence:  models.ConfidenceHigh,
			References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"},
		})
	}

	if r.RedirectLoop {
		findings = append(findings, models.Finding{
			RuleID:      "GS-RED-004",
			Title:       "Redirect Loop Detected",
			Category:    models.CategoryRedirects,
			Severity:    models.SeverityMedium,
			Description: "Following redirects returned to a previously visited URL, indicating a redirect loop.",
			Evidence:    fmt.Sprintf("Loop detected ending at %s", r.FinalURL),
			Impact:      "Browsers fail to load the page, causing availability issues for users and preventing full header/cookie inspection.",
			Remediation: "Review reverse proxy, CDN, and application rewrite rules to break the circular redirect.",
			AffectedURL: report.Target.InputURL,
			Confidence:  models.ConfidenceHigh,
		})
	}

	if r.LimitExceeded {
		findings = append(findings, models.Finding{
			RuleID:      "GS-RED-005",
			Title:       "Maximum Redirect Limit Exceeded",
			Category:    models.CategoryRedirects,
			Severity:    models.SeverityLow,
			Description: "The target redirected more times than the configured redirect limit.",
			Evidence:    fmt.Sprintf("Stopped at %s", r.FinalURL),
			Impact:      "Excessive redirect chains degrade performance and may prevent automated checks from inspecting the final page.",
			Remediation: "Consolidate redirect rules so clients reach the canonical HTTPS URL in one or two hops.",
			AffectedURL: report.Target.InputURL,
			Confidence:  models.ConfidenceHigh,
		})
	}

	// Evaluate HTTP-to-HTTPS redirect behavior when HTTP was actually reached.
	if r.HTTPCheckedURL != "" && r.HTTPStatusCode > 0 && !r.RedirectLoop && !r.LimitExceeded {
		if !r.HTTPRedirectsToHTTPS {
			findings = append(findings, models.Finding{
				RuleID:      "GS-RED-001",
				Title:       "HTTP Does Not Redirect to HTTPS",
				Category:    models.CategoryRedirects,
				Severity:    models.SeverityMedium,
				Description: "Requests to the plaintext HTTP endpoint did not redirect to an HTTPS URL.",
				Evidence:    fmt.Sprintf("HTTP probe %s returned %d and ended at %s", r.HTTPCheckedURL, r.HTTPStatusCode, r.HTTPFinalURL),
				Impact:      "Users entering the bare domain without 'https://' may communicate over unencrypted HTTP.",
				Remediation: "Configure a permanent redirect (301 or 308) from HTTP to the canonical HTTPS URL.",
				AffectedURL: r.HTTPCheckedURL,
				Confidence:  models.ConfidenceHigh,
				References:  []string{"https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html"},
			})
		}
	} else if r.HTTPCheckedURL != "" && r.HTTPStatusCode == 0 && report.Target.HTTPSAvailable {
		findings = append(findings, models.Finding{
			RuleID:      "GS-RED-006",
			Title:       "Plaintext HTTP Endpoint Not Reachable",
			Category:    models.CategoryRedirects,
			Severity:    models.SeverityInformational,
			Description: "The HTTPS endpoint is available, while the plaintext HTTP endpoint did not respond. This is generally a stricter configuration, not a vulnerability.",
			Evidence:    fmt.Sprintf("HTTP probe URL: %s", r.HTTPCheckedURL),
			Impact:      "No security impact; users who omit 'https://' may receive a connection error instead of an automatic redirect unless HSTS is preloaded.",
			Remediation: "No action required for security. Optionally serve a 301/308 redirect from HTTP to HTTPS for usability.",
			AffectedURL: r.HTTPCheckedURL,
			Confidence:  models.ConfidenceMedium,
		})
	}

	// Flag insecure final destination if the initial target was HTTPS or ended on HTTP unexpectedly.
	if report.Target.FinalURL != "" && !r.RedirectLoop && !r.LimitExceeded {
		if fp, err := url.Parse(report.Target.FinalURL); err == nil && strings.ToLower(fp.Scheme) == "http" {
			// Avoid duplicating GS-RED-001 when target itself was the HTTP probe URL.
			if report.Target.InputURL != r.HTTPCheckedURL || r.HTTPRedirectsToHTTPS {
				findings = append(findings, models.Finding{
					RuleID:      "GS-RED-003",
					Title:       "Final Destination Uses Unencrypted HTTP",
					Category:    models.CategoryRedirects,
					Severity:    models.SeverityMedium,
					Description: "After following redirects, the final URL uses plaintext HTTP rather than HTTPS.",
					Evidence:    fmt.Sprintf("Final URL: %s", report.Target.FinalURL),
					Impact:      "Content and cookies returned at the final destination lack transport encryption.",
					Remediation: "Ensure the canonical destination URL is served over HTTPS.",
					AffectedURL: report.Target.FinalURL,
					Confidence:  models.ConfidenceHigh,
				})
			}
		}
	}

	return findings
}

func parseHSTS(value string) (maxAge int64, hasMaxAge bool, hasIncludeSubDomains bool) {
	parts := strings.Split(value, ";")
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		k, v, hasEq := strings.Cut(p, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		switch k {
		case "max-age":
			if hasEq {
				v = strings.Trim(strings.TrimSpace(v), `"`)
				if n, err := strconv.ParseInt(v, 10, 64); err == nil {
					maxAge = n
					hasMaxAge = true
				}
			}
		case "includesubdomains":
			hasIncludeSubDomains = true
		}
	}
	return maxAge, hasMaxAge, hasIncludeSubDomains
}

func parseCSP(value string) map[string][]string {
	directives := make(map[string][]string)
	for _, segment := range strings.Split(value, ";") {
		segment = strings.TrimSpace(segment)
		if segment == "" {
			continue
		}
		fields := strings.Fields(segment)
		if len(fields) == 0 {
			continue
		}
		name := strings.ToLower(fields[0])
		if _, exists := directives[name]; !exists {
			// Per CSP spec, only the first occurrence of a directive takes effect.
			tokens := make([]string, 0, len(fields)-1)
			for _, f := range fields[1:] {
				tokens = append(tokens, strings.ToLower(f))
			}
			directives[name] = tokens
		}
	}
	return directives
}

func hasToken(tokens []string, want string) bool {
	want = strings.ToLower(want)
	for _, t := range tokens {
		if t == want {
			return true
		}
	}
	return false
}

func formatChainEvidence(chains ...[]models.RedirectHop) string {
	var parts []string
	for _, chain := range chains {
		for _, hop := range chain {
			if hop.Location != "" {
				parts = append(parts, fmt.Sprintf("%s (%d -> %s)", hop.URL, hop.StatusCode, hop.Location))
			}
		}
	}
	if len(parts) == 0 {
		return "Scheme downgrade observed during redirect trace"
	}
	return strings.Join(parts, " | ")
}
