package cli

import (
	"bytes"
	"strings"
	"testing"

	"github.com/gosentinel/gosentinel/internal/config"
)

func TestCLIVersionAndHelp(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run([]string{"version"}, &out, &errBuf); code != config.ExitOK {
		t.Fatalf("version exit code = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "GoSentinel") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"--help"}, &out, &errBuf); code != config.ExitOK {
		t.Fatalf("help exit code = %d, want 0", code)
	}
	if !strings.Contains(out.String(), "gosentinel scan") {
		t.Fatalf("unexpected help output: %q", out.String())
	}
}

func TestCLIInvalidCommandsAndURLs(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := Run(nil, &out, &errBuf); code != config.ExitUsage {
		t.Fatalf("no-args exit code = %d, want %d", code, config.ExitUsage)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"bogus"}, &out, &errBuf); code != config.ExitUsage {
		t.Fatalf("unknown cmd exit code = %d, want %d", code, config.ExitUsage)
	}

	out.Reset()
	errBuf.Reset()
	if code := Run([]string{"scan", "--url", "not-a-url"}, &out, &errBuf); code != config.ExitUsage {
		t.Fatalf("invalid url exit code = %d, want %d", code, config.ExitUsage)
	}
}
