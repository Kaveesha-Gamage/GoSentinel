package config

import (
	"testing"
	"time"
)

func TestValidateTargetURL(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		want    string
		wantErr bool
	}{
		{name: "valid https", input: "https://example.com", want: "https://example.com/"},
		{name: "valid http with path", input: "http://example.com/login", want: "http://example.com/login"},
		{name: "strips fragment", input: "https://example.com/app#section", want: "https://example.com/app"},
		{name: "normalizes scheme", input: "HTTPS://example.com:8443/api", want: "https://example.com:8443/api"},
		{name: "empty", input: "", wantErr: true},
		{name: "missing scheme", input: "example.com", wantErr: true},
		{name: "unsupported scheme", input: "ftp://example.com", wantErr: true},
		{name: "missing host", input: "https:///path", wantErr: true},
		{name: "embedded credentials", input: "https://user:pass@example.com", wantErr: true},
		{name: "javascript scheme", input: "javascript:alert(1)", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ValidateTargetURL(tc.input)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %q, got nil (%v)", tc.input, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %q: %v", tc.input, err)
			}
			if got.String() != tc.want {
				t.Fatalf("got %q, want %q", got.String(), tc.want)
			}
		})
	}
}

func TestScanConfigValidate(t *testing.T) {
	cfg := DefaultScanConfig()
	cfg.TargetURL = "https://example.com"
	cfg.Format = "JSON"
	cfg.Timeout = 15 * time.Second
	cfg.MaxRedirects = 5
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}
	if cfg.Format != FormatJSON {
		t.Fatalf("expected format normalized to json, got %q", cfg.Format)
	}

	bad := DefaultScanConfig()
	bad.TargetURL = "https://example.com"
	bad.Format = "xml"
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for unsupported format")
	}

	bad = DefaultScanConfig()
	bad.TargetURL = "https://example.com"
	bad.Timeout = 0
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for zero timeout")
	}

	bad = DefaultScanConfig()
	bad.TargetURL = "https://example.com"
	bad.MaxRedirects = 50
	if err := bad.Validate(); err == nil {
		t.Fatal("expected error for excessive max-redirects")
	}
}
