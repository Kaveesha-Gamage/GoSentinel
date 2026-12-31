package reporter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/gosentinel/gosentinel/internal/models"
)

func sampleReport() *models.ScanReport {
	now := time.Date(2026, 12, 29, 6, 0, 0, 0, time.UTC)
	return &models.ScanReport{
		SchemaVersion: models.SchemaVersion,
		Metadata: models.ScanMetadata{
			ToolName:    "GoSentinel",
			ToolVersion: "1.0.0",
			StartedAt:   now,
			CompletedAt: now.Add(250 * time.Millisecond),
			DurationMs:  250,
		},
		Target: models.TargetInfo{
			InputURL:       "https://example.com/",
			Scheme:         "https",
			Host:           "example.com",
			FinalURL:       "https://example.com/",
			HTTPSAvailable: true,
		},
		HTTP: models.HTTPInfo{
			InspectedURL: "https://example.com/",
			StatusCode:   200,
			StatusText:   "200 OK",
			Protocol:     "HTTP/2.0",
		},
		TLS: models.TLSInfo{
			Checked:             true,
			CheckedURL:          "https://example.com/",
			Available:           true,
			ObservedProtocol:    "TLS 1.3",
			ObservedCipherSuite: "TLS_AES_128_GCM_SHA256",
			ChainVerified:       true,
			HostnameValid:       true,
			NotTested:           []string{"Full cipher enumeration"},
		},
		Findings: []models.Finding{
			{
				ID:          "GS-001",
				RuleID:      "GS-HDR-001",
				Title:       "Missing HSTS Header",
				Category:    models.CategoryHeaders,
				Severity:    models.SeverityMedium,
				Description: "HSTS header absent.",
				Evidence:    "Header missing.",
				Impact:      "Downgrade risk.",
				Remediation: "Add HSTS.",
				AffectedURL: "https://example.com/",
				Confidence:  models.ConfidenceHigh,
			},
		},
		Summary: models.SeveritySummary{Total: 1, Medium: 1},
	}
}

func TestWriteJSON(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteJSON(&buf, sampleReport()); err != nil {
		t.Fatalf("WriteJSON failed: %v", err)
	}

	var decoded models.ScanReport
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("output is not valid JSON: %v", err)
	}
	if decoded.SchemaVersion != models.SchemaVersion {
		t.Fatalf("got schema version %q, want %q", decoded.SchemaVersion, models.SchemaVersion)
	}
	if decoded.Summary.Medium != 1 || len(decoded.Findings) != 1 {
		t.Fatalf("unexpected decoded summary/findings: %+v", decoded.Summary)
	}
}

func TestWriteTerminal(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteTerminal(&buf, sampleReport(), TerminalOptions{NoColor: true}); err != nil {
		t.Fatalf("WriteTerminal failed: %v", err)
	}
	out := buf.String()
	for _, want := range []string{
		"GoSentinel - HTTP Security & TLS Configuration Audit Report",
		"https://example.com/",
		"TLS 1.3",
		"GS-001",
		"Missing HSTS Header",
		"Full cipher enumeration",
		"passive configuration auditor",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("terminal output missing %q", want)
		}
	}
	if strings.Contains(out, "\033[") {
		t.Error("expected no ANSI codes when NoColor is true")
	}
}
