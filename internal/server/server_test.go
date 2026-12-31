package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gosentinel/gosentinel/internal/models"
)

func newTestServer(t *testing.T, allowPrivate bool) *Server {
	t.Helper()
	srv, err := New(Options{
		Host:            "127.0.0.1",
		Port:            0,
		DefaultTimeout:  5 * time.Second,
		DefaultMaxRedir: 10,
		AllowPrivate:    allowPrivate,
		Version:         "1.0.0-test",
	})
	if err != nil {
		t.Fatalf("New server: %v", err)
	}
	return srv
}

func TestSecurityHeadersAndIndex(t *testing.T) {
	srv := newTestServer(t, false)
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "GoSentinel") {
		t.Fatal("expected GoSentinel title in HTML")
	}
	if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q", got)
	}
	if got := rec.Header().Get("X-Frame-Options"); got != "DENY" {
		t.Fatalf("X-Frame-Options = %q", got)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || strings.Contains(csp, "unsafe-inline") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}
}

func TestHealthAndSampleEndpoints(t *testing.T) {
	srv := newTestServer(t, true)
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/health", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d", rec.Code)
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if health["allow_private_mode"] != true {
		t.Fatalf("expected allow_private_mode=true, got %+v", health)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/sample", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("sample status = %d", rec.Code)
	}
	var report models.ScanReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatalf("decode sample report: %v", err)
	}
	if report.SchemaVersion != models.SchemaVersion {
		t.Fatalf("unexpected schema version %q", report.SchemaVersion)
	}

	// Ensure direct static access to sample-report.json is hidden.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/sample-report.json", nil))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for /sample-report.json, got %d", rec.Code)
	}
}

func TestScanRejectsPrivateOptInWhenServerDisablesIt(t *testing.T) {
	srv := newTestServer(t, false)
	body := `{"url":"http://127.0.0.1:8080","allow_private":true}`
	req := httptest.NewRequest(http.MethodPost, "/api/scan", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 when allow_private disabled on server, got %d (%s)", rec.Code, rec.Body.String())
	}
}

func TestScanAndHistoryEndToEnd(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Add("Set-Cookie", "sid=SECRET_VALUE; Path=/")
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	srv := newTestServer(t, true)
	h := srv.Handler()

	payload, _ := json.Marshal(map[string]any{
		"url":           target.URL,
		"allow_private": true,
		"timeout":       "5s",
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/scan", bytes.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("scan status = %d (%s)", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "SECRET_VALUE") {
		t.Fatal("cookie value leaked in API response")
	}

	scanID := rec.Header().Get("X-GoSentinel-Scan-ID")
	if scanID == "" {
		t.Fatal("expected X-GoSentinel-Scan-ID header")
	}

	// History list should contain our scan.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/history", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), scanID) {
		t.Fatalf("history missing %s: %d %s", scanID, rec.Code, rec.Body.String())
	}

	// History detail should return the full report.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/history/"+scanID, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("history get status = %d", rec.Code)
	}
}
