package scanner

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"strings"
	"testing"
)

func TestIsBlockedIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1",
		"10.0.0.5",
		"172.16.1.2",
		"192.168.1.10",
		"169.254.169.254",
		"0.0.0.0",
		"100.64.0.1",
		"::1",
		"fc00::1",
		"fe80::1",
		"::ffff:127.0.0.1",
		"::ffff:192.168.0.1",
	}
	for _, s := range blocked {
		if !IsBlockedIP(net.ParseIP(s)) {
			t.Errorf("expected %s to be blocked", s)
		}
	}

	allowed := []string{
		"93.184.216.34",
		"1.1.1.1",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range allowed {
		if IsBlockedIP(net.ParseIP(s)) {
			t.Errorf("expected %s to be allowed", s)
		}
	}
}

func TestResolveAndCheckBlocksLoopback(t *testing.T) {
	_, err := ResolveAndCheck(context.Background(), "127.0.0.1", false)
	if !errors.Is(err, ErrBlockedAddress) {
		t.Fatalf("expected ErrBlockedAddress, got %v", err)
	}

	ips, err := ResolveAndCheck(context.Background(), "127.0.0.1", true)
	if err != nil {
		t.Fatalf("expected loopback allowed when allowPrivate=true, got %v", err)
	}
	if len(ips) != 1 || !ips[0].Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("unexpected ips: %v", ips)
	}
}

func TestExtractHTTPInfoRedactsSensitiveHeaders(t *testing.T) {
	h := http.Header{}
	h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
	h.Set("Content-Security-Policy", "default-src 'self'")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Set-Cookie", "session=supersecret123; Secure; HttpOnly")
	h.Set("Authorization", "Bearer topsecret")

	resp := &http.Response{
		StatusCode: 200,
		Status:     "200 OK",
		Proto:      "HTTP/2.0",
		Header:     h,
	}

	info := ExtractHTTPInfo(resp, "https://example.com/")
	if !info.SecurityHeaders.StrictTransportSecurity.Present {
		t.Fatal("expected HSTS present")
	}
	if !info.SecurityHeaders.ContentSecurityPolicy.Present {
		t.Fatal("expected CSP present")
	}
	if !info.SecurityHeaders.XContentTypeOptions.Present {
		t.Fatal("expected X-Content-Type-Options present")
	}
	if info.SecurityHeaders.PermissionsPolicy.Present {
		t.Fatal("expected Permissions-Policy absent")
	}
	if _, leaked := info.ResponseHeaders["set-cookie"]; leaked {
		t.Fatal("set-cookie must not appear in response_headers")
	}
	if _, leaked := info.ResponseHeaders["authorization"]; leaked {
		t.Fatal("authorization must not appear in response_headers")
	}
}

func TestParseRawSetCookiesOmitsValues(t *testing.T) {
	raw := []string{
		"session_id=SECRET_VALUE_XYZ; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=3600",
		"theme=dark; Path=/; SameSite=None",
		"legacy_auth=ANOTHER_SECRET; Expires=Wed, 21 Oct 2035 07:28:00 GMT",
	}

	cookies := ParseRawSetCookies(raw, "https://example.com/", true)
	if len(cookies) != 3 {
		t.Fatalf("expected 3 cookies, got %d", len(cookies))
	}

	c0 := cookies[0]
	if c0.Name != "session_id" || !c0.Secure || !c0.HttpOnly || !c0.SameSiteExplicit || c0.SameSite != "Strict" || !c0.HasMaxAge || c0.MaxAge != 3600 || c0.SessionCookie || !c0.LikelySensitive {
		t.Fatalf("unexpected cookie 0: %+v", c0)
	}

	c1 := cookies[1]
	if c1.Name != "theme" || c1.Secure || c1.HttpOnly || c1.SameSite != "None" || !c1.SameSiteExplicit || !c1.SessionCookie || c1.LikelySensitive {
		t.Fatalf("unexpected cookie 1: %+v", c1)
	}

	c2 := cookies[2]
	if c2.Name != "legacy_auth" || c2.SameSiteExplicit || !c2.HasExpires || c2.SessionCookie || !c2.LikelySensitive {
		t.Fatalf("unexpected cookie 2: %+v", c2)
	}

	// Ensure secret values are nowhere in formatted structs.
	for _, c := range cookies {
		if strings.Contains(c.Name, "SECRET") || strings.Contains(c.Expires, "SECRET") {
			t.Fatalf("secret value leaked into CookieInfo: %+v", c)
		}
	}
}

func TestTLSVersionName(t *testing.T) {
	if got := tlsVersionName(tls.VersionTLS13); got != "TLS 1.3" {
		t.Fatalf("got %q", got)
	}
	if got := tlsVersionName(tls.VersionTLS12); got != "TLS 1.2" {
		t.Fatalf("got %q", got)
	}
	if got := tlsVersionName(tls.VersionTLS10); got != "TLS 1.0" {
		t.Fatalf("got %q", got)
	}
}
