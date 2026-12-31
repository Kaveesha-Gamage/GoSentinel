package integration

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gosentinel/gosentinel/internal/analyzer"
	"github.com/gosentinel/gosentinel/internal/config"
	"github.com/gosentinel/gosentinel/internal/models"
	"github.com/gosentinel/gosentinel/internal/reporter"
	"github.com/gosentinel/gosentinel/internal/scanner"
)

func generateTestCert(t *testing.T, dnsNames []string, ips []net.IP, notBefore, notAfter time.Time) (tls.Certificate, *x509.CertPool) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "GoSentinel Test Root CA"},
		NotBefore:             time.Now().Add(-48 * time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "GoSentinel Test Leaf"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
	return tlsCert, pool
}

func runFullScan(t *testing.T, targetURL string, allowPrivate bool, roots *x509.CertPool) *models.ScanReport {
	t.Helper()
	cfg := config.DefaultScanConfig()
	cfg.TargetURL = targetURL
	cfg.Timeout = 5 * time.Second
	cfg.AllowPrivate = allowPrivate
	cfg.RootCAs = roots
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate config: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	report := scanner.Run(ctx, cfg, "1.0.0-test")
	analyzer.Analyze(report)
	return report
}

func TestIntegrationProperlyConfiguredHeadersAndValidTLS(t *testing.T) {
	cert, pool := generateTestCert(
		t,
		[]string{"localhost"},
		[]net.IP{net.ParseIP("127.0.0.1")},
		time.Now().Add(-1*time.Hour),
		time.Now().Add(180*24*time.Hour),
	)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=()")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		w.Header().Set("Cross-Origin-Embedder-Policy", "require-corp")
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	report := runFullScan(t, srv.URL, true, pool)
	if !report.TLS.Available || !report.TLS.ChainVerified || !report.TLS.HostnameValid {
		t.Fatalf("expected valid verified TLS, got %+v", report.TLS)
	}
	if report.Summary.Total != 0 {
		t.Fatalf("expected 0 findings, got %d: %+v", report.Summary.Total, report.Findings)
	}

	// Ensure JSON report renders cleanly.
	var buf bytes.Buffer
	if err := reporter.WriteJSON(&buf, report); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
}

func TestIntegrationMissingHeadersAndInsecureCookiesRedacted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session_token=SUPER_SECRET_DO_NOT_LEAK; Path=/")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	report := runFullScan(t, srv.URL, true, nil)

	if len(report.Cookies) != 1 || report.Cookies[0].Name != "session_token" {
		t.Fatalf("expected session_token cookie, got %+v", report.Cookies)
	}

	var buf bytes.Buffer
	if err := reporter.WriteJSON(&buf, report); err != nil {
		t.Fatalf("WriteJSON: %v", err)
	}
	if strings.Contains(buf.String(), "SUPER_SECRET_DO_NOT_LEAK") {
		t.Fatal("cookie value leaked into JSON report")
	}

	var termBuf bytes.Buffer
	if err := reporter.WriteTerminal(&termBuf, report, reporter.TerminalOptions{NoColor: true}); err != nil {
		t.Fatalf("WriteTerminal: %v", err)
	}
	if strings.Contains(termBuf.String(), "SUPER_SECRET_DO_NOT_LEAK") {
		t.Fatal("cookie value leaked into terminal report")
	}

	hasCSP := false
	hasCookieSecure := false
	for _, f := range report.Findings {
		if f.RuleID == "GS-HDR-003" {
			hasCSP = true
		}
		if f.RuleID == "GS-CKI-001" {
			hasCookieSecure = true
		}
	}
	if !hasCSP || !hasCookieSecure {
		t.Fatalf("expected missing CSP and missing Secure cookie findings, got %+v", report.Findings)
	}
}

func TestIntegrationHTTPToHTTPSRedirect(t *testing.T) {
	cert, pool := generateTestCert(
		t,
		[]string{"localhost"},
		[]net.IP{net.ParseIP("127.0.0.1")},
		time.Now().Add(-1*time.Hour),
		time.Now().Add(90*24*time.Hour),
	)

	httpsSrv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		w.WriteHeader(http.StatusOK)
	}))
	httpsSrv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	httpsSrv.StartTLS()
	defer httpsSrv.Close()

	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, httpsSrv.URL+"/secure", http.StatusMovedPermanently)
	}))
	defer httpSrv.Close()

	report := runFullScan(t, httpSrv.URL, true, pool)
	if !report.Redirects.HTTPRedirectsToHTTPS {
		t.Fatalf("expected HTTPRedirectsToHTTPS=true, got %+v", report.Redirects)
	}
	if !strings.HasPrefix(report.Target.FinalURL, "https://") {
		t.Fatalf("expected final URL on https, got %q", report.Target.FinalURL)
	}
	if len(report.Redirects.TargetChain) != 2 {
		t.Fatalf("expected 2 redirect hops, got %d: %+v", len(report.Redirects.TargetChain), report.Redirects.TargetChain)
	}
	if !report.TLS.ChainVerified {
		t.Fatalf("expected TLS chain verified after redirect, got %+v", report.TLS)
	}
}

func TestIntegrationExpiredCertificate(t *testing.T) {
	cert, pool := generateTestCert(
		t,
		[]string{"localhost"},
		[]net.IP{net.ParseIP("127.0.0.1")},
		time.Now().Add(-60*24*time.Hour),
		time.Now().Add(-5*24*time.Hour),
	)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	report := runFullScan(t, srv.URL, true, pool)
	if !report.TLS.Available {
		t.Fatalf("expected TLS available for expired cert inspection, got %+v", report.TLS)
	}
	if report.TLS.ChainVerified {
		t.Fatal("expired certificate must never be reported as ChainVerified=true")
	}
	if report.TLS.Certificate == nil || !report.TLS.Certificate.Expired {
		t.Fatalf("expected Certificate.Expired=true, got %+v", report.TLS.Certificate)
	}

	foundExpired := false
	for _, f := range report.Findings {
		if f.RuleID == "GS-TLS-002" && f.Severity == models.SeverityHigh {
			foundExpired = true
		}
	}
	if !foundExpired {
		t.Fatalf("expected GS-TLS-002 High finding for expired cert, got %+v", report.Findings)
	}
}

func TestIntegrationHostnameMismatchCertificate(t *testing.T) {
	cert, pool := generateTestCert(
		t,
		[]string{"wrong.example.com"},
		nil,
		time.Now().Add(-1*time.Hour),
		time.Now().Add(90*24*time.Hour),
	)

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	defer srv.Close()

	report := runFullScan(t, srv.URL, true, pool)
	if report.TLS.ChainVerified || report.TLS.HostnameValid {
		t.Fatalf("expected hostname mismatch to fail verification, got %+v", report.TLS)
	}

	foundMismatch := false
	for _, f := range report.Findings {
		if f.RuleID == "GS-TLS-005" {
			foundMismatch = true
		}
	}
	if !foundMismatch {
		t.Fatalf("expected GS-TLS-005 finding, got %+v", report.Findings)
	}
}

func TestIntegrationRedirectLoop(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/a" {
			http.Redirect(w, r, "/b", http.StatusFound)
			return
		}
		http.Redirect(w, r, "/a", http.StatusFound)
	}))
	defer srv.Close()

	report := runFullScan(t, srv.URL+"/a", true, nil)
	if !report.Redirects.RedirectLoop {
		t.Fatalf("expected RedirectLoop=true, got %+v", report.Redirects)
	}

	foundLoop := false
	for _, f := range report.Findings {
		if f.RuleID == "GS-RED-004" {
			foundLoop = true
		}
	}
	if !foundLoop {
		t.Fatalf("expected GS-RED-004 finding, got %+v", report.Findings)
	}
}

func TestIntegrationUnavailableServer(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	report := runFullScan(t, "http://"+addr+"/", true, nil)
	if report.HTTP.StatusCode != 0 {
		t.Fatalf("expected status 0 for closed port, got %d", report.HTTP.StatusCode)
	}
	if len(report.Errors) == 0 {
		t.Fatal("expected scan errors for unreachable server")
	}
}

func TestIntegrationInvalidURLAndPrivateIPBlock(t *testing.T) {
	if _, err := config.ValidateTargetURL("not-a-valid-url"); err == nil {
		t.Fatal("expected error for invalid URL")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	report := runFullScan(t, srv.URL, false, nil)
	if report.HTTP.StatusCode != 0 {
		t.Fatalf("expected loopback target blocked when AllowPrivate=false, got status %d", report.HTTP.StatusCode)
	}
	if len(report.Errors) == 0 || !strings.Contains(report.Errors[0].Message, scanner.ErrBlockedAddress.Error()) {
		t.Fatalf("expected blocked address error, got %+v", report.Errors)
	}
}
