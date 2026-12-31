package analyzer

import (
	"testing"
	"time"

	"github.com/gosentinel/gosentinel/internal/models"
)

func TestAnalyzeProperlyHardenedSite(t *testing.T) {
	report := &models.ScanReport{
		Target: models.TargetInfo{
			InputURL:       "https://secure.example.com/",
			Scheme:         "https",
			Host:           "secure.example.com",
			FinalURL:       "https://secure.example.com/",
			HTTPSAvailable: true,
			HTTPAvailable:  true,
		},
		HTTP: models.HTTPInfo{
			InspectedURL: "https://secure.example.com/",
			StatusCode:   200,
			SecurityHeaders: models.HeaderSnapshot{
				StrictTransportSecurity: models.HeaderEntry{Name: "Strict-Transport-Security", Present: true, Value: "max-age=31536000; includeSubDomains"},
				ContentSecurityPolicy:   models.HeaderEntry{Name: "Content-Security-Policy", Present: true, Value: "default-src 'self'; frame-ancestors 'none'"},
				XContentTypeOptions:     models.HeaderEntry{Name: "X-Content-Type-Options", Present: true, Value: "nosniff"},
				XFrameOptions:           models.HeaderEntry{Name: "X-Frame-Options", Present: true, Value: "DENY"},
				ReferrerPolicy:          models.HeaderEntry{Name: "Referrer-Policy", Present: true, Value: "strict-origin-when-cross-origin"},
				PermissionsPolicy:       models.HeaderEntry{Name: "Permissions-Policy", Present: true, Value: "camera=(), microphone=()"},
				CrossOriginOpenerPolicy: models.HeaderEntry{Name: "Cross-Origin-Opener-Policy", Present: true, Value: "same-origin"},
				CrossOriginResourcePol:  models.HeaderEntry{Name: "Cross-Origin-Resource-Policy", Present: true, Value: "same-origin"},
				CrossOriginEmbedderPol:  models.HeaderEntry{Name: "Cross-Origin-Embedder-Policy", Present: true, Value: "require-corp"},
			},
		},
		Redirects: models.RedirectInfo{
			HTTPCheckedURL:       "http://secure.example.com/",
			HTTPStatusCode:       301,
			HTTPFinalURL:         "https://secure.example.com/",
			HTTPRedirectsToHTTPS: true,
		},
		TLS: models.TLSInfo{
			Checked:             true,
			CheckedURL:          "https://secure.example.com/",
			Available:           true,
			ObservedProtocol:    "TLS 1.3",
			ObservedCipherSuite: "TLS_AES_256_GCM_SHA384",
			ChainVerified:       true,
			HostnameValid:       true,
			Certificate: &models.CertificateInfo{
				Subject:            "CN=secure.example.com",
				Issuer:             "CN=Trusted CA",
				NotBefore:          time.Now().Add(-24 * time.Hour),
				NotAfter:           time.Now().Add(180 * 24 * time.Hour),
				DaysRemaining:      180,
				SignatureAlgorithm: "SHA256-RSA",
				PublicKeyAlgorithm: "RSA",
				PublicKeyBits:      2048,
			},
		},
		Cookies: []models.CookieInfo{
			{
				Name:              "session_id",
				Secure:            true,
				HttpOnly:          true,
				SameSite:          "Strict",
				SameSiteExplicit:  true,
				SessionCookie:     true,
				LikelySensitive:   true,
				ReturnedOverHTTPS: true,
				AffectedURL:       "https://secure.example.com/",
			},
		},
	}

	Analyze(report)
	if report.Summary.Total != 0 {
		t.Fatalf("expected 0 findings for hardened site, got %d: %+v", report.Summary.Total, report.Findings)
	}
}

func TestAnalyzeContextAwareXFrameAndCSP(t *testing.T) {
	report := &models.ScanReport{
		Target: models.TargetInfo{InputURL: "https://example.com/", FinalURL: "https://example.com/"},
		HTTP: models.HTTPInfo{
			InspectedURL: "https://example.com/",
			StatusCode:   200,
			SecurityHeaders: models.HeaderSnapshot{
				ContentSecurityPolicy: models.HeaderEntry{
					Name:    "Content-Security-Policy",
					Present: true,
					Value:   "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'none'",
				},
			},
		},
	}

	Analyze(report)

	hasXFO := false
	hasUnsafeInline := false
	hasUnsafeEval := false
	for _, f := range report.Findings {
		if f.RuleID == "GS-HDR-006" {
			hasXFO = true
		}
		if f.Title == "CSP Allows 'unsafe-inline' Scripts" {
			hasUnsafeInline = true
		}
		if f.Title == "CSP Allows 'unsafe-eval'" {
			hasUnsafeEval = true
		}
	}
	if hasXFO {
		t.Fatal("should not report missing X-Frame-Options when CSP frame-ancestors is present")
	}
	if !hasUnsafeInline || !hasUnsafeEval {
		t.Fatalf("expected unsafe-inline and unsafe-eval findings, got %+v", report.Findings)
	}
}

func TestAnalyzeSeveritySortingAndUniqueIDs(t *testing.T) {
	report := &models.ScanReport{
		Target: models.TargetInfo{InputURL: "https://example.com/", FinalURL: "https://example.com/"},
		HTTP: models.HTTPInfo{
			InspectedURL: "https://example.com/",
			StatusCode:   200,
		},
		TLS: models.TLSInfo{
			Checked:          true,
			CheckedURL:       "https://example.com/",
			Available:        true,
			ObservedProtocol: "TLS 1.0",
			ChainVerified:    false,
			HostnameValid:    false,
			Certificate: &models.CertificateInfo{
				Subject:       "CN=other.example.com",
				Expired:       true,
				DaysRemaining: -10,
				NotAfter:      time.Now().Add(-10 * 24 * time.Hour),
			},
		},
		Cookies: []models.CookieInfo{
			{
				Name:              "ui_pref",
				Secure:            false,
				HttpOnly:          false,
				SameSiteExplicit:  false,
				LikelySensitive:   false,
				ReturnedOverHTTPS: false,
				AffectedURL:       "http://example.com/",
			},
		},
	}

	Analyze(report)
	if len(report.Findings) == 0 {
		t.Fatal("expected findings")
	}

	seenIDs := map[string]bool{}
	prevRank := 999
	for _, f := range report.Findings {
		if seenIDs[f.ID] {
			t.Fatalf("duplicate finding ID %s", f.ID)
		}
		seenIDs[f.ID] = true
		r := f.Severity.Rank()
		if r > prevRank {
			t.Fatalf("findings not sorted descending by severity: %+v", report.Findings)
		}
		prevRank = r
	}
	if report.Summary.Total != len(report.Findings) {
		t.Fatalf("summary total %d != findings len %d", report.Summary.Total, len(report.Findings))
	}
	if report.Summary.High == 0 {
		t.Fatalf("expected High findings for expired cert + TLS 1.0 + hostname mismatch, got summary %+v", report.Summary)
	}
}

func TestAnalyzeCookieContextSeverity(t *testing.T) {
	report := &models.ScanReport{
		Target: models.TargetInfo{InputURL: "https://example.com/", FinalURL: "https://example.com/"},
		Cookies: []models.CookieInfo{
			{Name: "sessionid", LikelySensitive: true, ReturnedOverHTTPS: true, SameSite: "None", SameSiteExplicit: true, AffectedURL: "https://example.com/"},
			{Name: "theme", LikelySensitive: false, ReturnedOverHTTPS: false, SameSiteExplicit: false, AffectedURL: "http://example.com/"},
		},
	}

	Analyze(report)

	var foundSensitiveNoSecure, foundSameSiteNoneNoSecure, foundThemeNoHttpOnlyLow bool
	for _, f := range report.Findings {
		switch f.RuleID {
		case "GS-CKI-001":
			if f.Severity == models.SeverityMedium && f.Title == `Cookie "sessionid" Missing Secure Attribute` {
				foundSensitiveNoSecure = true
			}
		case "GS-CKI-004":
			if f.Severity == models.SeverityMedium {
				foundSameSiteNoneNoSecure = true
			}
		case "GS-CKI-002":
			if f.Severity == models.SeverityLow && f.Title == `Cookie "theme" Missing HttpOnly Attribute` {
				foundThemeNoHttpOnlyLow = true
			}
		}
	}
	if !foundSensitiveNoSecure || !foundSameSiteNoneNoSecure || !foundThemeNoHttpOnlyLow {
		t.Fatalf("unexpected cookie findings: %+v", report.Findings)
	}
}
