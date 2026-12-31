# GoSentinel

**Build. Detect. Analyze. Secure.**

GoSentinel is a passive, zero-dependency **HTTP Security & TLS Configuration Auditor** written in Go. It inspects authorized websites and web applications for common HTTP security header gaps, TLS certificate issues, insecure cookie attributes, and HTTP-to-HTTPS redirect misconfigurations—then generates structured, severity-classified **Terminal** and **JSON** assessment reports.

> **Important Scope Notice:** GoSentinel is a **passive configuration auditor**, not a full penetration testing suite or exploit scanner. Configuration observations highlight hardening opportunities and do not prove exploitability. Only scan systems you own or have explicit written authorization to assess.

---

## Project Objectives

- Evaluate web transport and HTTP security configurations accurately without aggressive probing.
- Provide clear, evidence-backed findings with realistic severity classifications and actionable remediation guidance.
- Demonstrate clean, modular, beginner-friendly Go software engineering using only the Go standard library.
- Serve as a practical tool for students, developers, sysadmins, and application security engineers.

## Features

- **HTTP Security Header Analyzer**: Evaluates `Strict-Transport-Security`, `Content-Security-Policy` (including unsafe directive checks), `X-Content-Type-Options`, `X-Frame-Options` (context-aware with CSP `frame-ancestors`), `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`, and `Cross-Origin-Embedder-Policy`.
- **TLS & Certificate Analyzer**: Checks HTTPS availability, performs a strictly verified handshake first, inspects certificate subject/issuer/validity dates/remaining days/key size/signature algorithm/hostname validity/self-signed state, records the **observed** negotiated TLS version and cipher suite, and explicitly lists what a single passive handshake does *not* test.
- **Cookie Security Analyzer**: Inspects `Set-Cookie` attributes (`Secure`, `HttpOnly`, explicit `SameSite`, `Expires`, `Max-Age`) with context-aware severity while **never storing or displaying cookie values**.
- **HTTP/HTTPS Behavior Analyzer**: Traces redirect chains hop by hop, enforces a configurable redirect limit, detects redirect loops, identifies HTTPS-to-HTTP downgrades, and checks whether HTTP redirects to HTTPS.
- **Risk Assessment Engine**: Centralized rule evaluation with deterministic finding IDs (`GS-001`, ...), consistent severity ordering (`Critical`, `High`, `Medium`, `Low`, `Informational`), confidence levels, evidence, impact, remediation, and references.
- **Dual Reporting Engine**: Clean terminal reports (optional ANSI color, honors `NO_COLOR`) and stable schema-versioned (`"1.0"`) JSON reports with optional file output.
- **Built-in Safety Guardrails**: Rejects loopback, private (RFC 1918 / RFC 4193), link-local, multicast, and cloud metadata IPs at **dial time** (mitigating DNS rebinding) unless `--allow-private` is explicitly passed for authorized lab environments.

## Technology Stack

- **Language:** Go (`go 1.27`)
- **Dependencies:** Go standard library only (`net/http`, `crypto/tls`, `crypto/x509`, `net/netip`, `flag`, `encoding/json`, `context`, `time`, etc.) — zero external dependencies.
- **Testing:** Go `testing` package with local `httptest` servers and dynamically generated ECDSA X.509 test certificates.
- **Container & CI:** Multi-stage non-root `Dockerfile` and GitHub Actions workflow (`.github/workflows/go.yml`).

---

## Architecture Overview

```mermaid
flowchart TD
    User["Operator (CLI)"] --> Main["cmd/gosentinel/main.go"]
    Main --> CLI["internal/cli<br/>(root, scan, version)"]
    CLI --> Config["internal/config<br/>(URL validation & defaults)"]
    CLI --> Scanner["internal/scanner<br/>(orchestrator)"]

    subgraph Scanners["Passive Scanner Modules"]
        Scanner --> NetGuard["netguard.go<br/>(SSRF / Private IP Guard)"]
        Scanner --> Client["client.go<br/>(Hardened HTTP Client)"]
        Scanner --> Redirects["redirects.go<br/>(HTTP/HTTPS & Loop Trace)"]
        Scanner --> Headers["headers.go<br/>(9 Security Headers)"]
        Scanner --> Cookies["cookies.go<br/>(Set-Cookie Metadata Only)"]
        Scanner --> TLS["tls.go<br/>(Verified TLS + Metadata Fallback)"]
    end

    Client --> NetGuard
    TLS --> NetGuard

    Scanners --> Models["internal/models<br/>(ScanReport, Finding, Severity)"]
    Models --> Analyzer["internal/analyzer<br/>(rules, severity, findings)"]
    Analyzer --> Models
    Models --> Reporters["internal/reporter"]

    subgraph Output["Reporting Engine"]
        Reporters --> Terminal["terminal.go<br/>(Human-readable report)"]
        Reporters --> JSON["json.go<br/>(Schema v1.0 JSON)"]
    end

    Terminal --> Out["stdout / file"]
    JSON --> Out
```

### Scan Workflow

```mermaid
flowchart LR
    A["Validate URL & Flags"] --> B["Resolve & Check IP<br/>(netguard)"]
    B --> C["Trace Target Redirects<br/>(max-redirects, loop check)"]
    C --> D["Extract Headers &<br/>Redacted Cookie Flags"]
    D --> E["Probe HTTP -> HTTPS<br/>Redirect (port 80)"]
    E --> F["Verified TLS Handshake<br/>(metadata-only if invalid)"]
    F --> G["Evaluate Rules &<br/>Assign Severity"]
    G --> H["Sort Findings &<br/>Render Terminal / JSON"]
```

## Project Structure

```text
gosentinel/
├── cmd/
│   └── gosentinel/
│       └── main.go
├── internal/
│   ├── analyzer/
│   │   ├── analyzer_test.go
│   │   ├── findings.go
│   │   ├── rules.go
│   │   └── severity.go
│   ├── cli/
│   │   ├── cli_test.go
│   │   ├── root.go
│   │   ├── scan.go
│   │   └── version.go
│   ├── config/
│   │   ├── config.go
│   │   └── config_test.go
│   ├── models/
│   │   ├── finding.go
│   │   └── scan.go
│   ├── reporter/
│   │   ├── json.go
│   │   ├── reporter_test.go
│   │   └── terminal.go
│   └── scanner/
│       ├── client.go
│       ├── cookies.go
│       ├── headers.go
│       ├── netguard.go
│       ├── orchestrator.go
│       ├── redirects.go
│       ├── scanner_test.go
│       └── tls.go
├── tests/
│   └── integration/
│       └── integration_test.go
├── docs/
│   ├── architecture.md
│   ├── detection-rules.md
│   ├── report-schema.md
│   └── user-guide.md
├── examples/
│   └── sample-report.json
├── .github/
│   └── workflows/
│       └── go.yml
├── .dockerignore
├── .gitignore
├── Dockerfile
├── LICENSE
├── Makefile
├── go.mod
└── README.md
```

---

## Installation & Build

### Prerequisites

- Go `1.27` or later

### Build from source

```bash
go build -o gosentinel ./cmd/gosentinel
```

On Windows PowerShell:

```powershell
go build -o gosentinel.exe ./cmd/gosentinel
```

### Cross-platform builds

```bash
make build-all
```

Or manually (zero-dependency static builds):

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o bin/gosentinel-linux-amd64 ./cmd/gosentinel
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -o bin/gosentinel-darwin-arm64 ./cmd/gosentinel
```

---

## Usage Examples

```bash
# Start the interactive local web dashboard (http://127.0.0.1:8080)
gosentinel serve --port 8080

# Allow authorized local/lab targets inside the web UI
gosentinel serve --port 8080 --allow-private

# Terminal report (default)
gosentinel scan --url https://example.com

# JSON report to stdout
gosentinel scan --url https://example.com --format json

# Save JSON report to file
gosentinel scan --url https://example.com --format json --output report.json

# Custom timeout and redirect limit
gosentinel scan --url https://example.com --timeout 15s --max-redirects 5

# Authorized local/lab environment (explicit opt-in for private/loopback IPs)
gosentinel scan --url http://127.0.0.1:8080 --allow-private

# Help and version
gosentinel --help
gosentinel scan --help
gosentinel version
```

### CLI Reference

| Flag | Default | Description |
| --- | --- | --- |
| `--url` | *(required)* | Target HTTP or HTTPS URL to audit |
| `--format` | `terminal` | Output format (`terminal` or `json`) |
| `--output` | *(stdout)* | File path to save the generated report |
| `--timeout` | `10s` | Per-request and TLS handshake timeout |
| `--max-redirects` | `10` | Maximum redirects to follow (`0`–`30`) |
| `--allow-private` | `false` | Allow private/loopback/local IPs (authorized lab use only) |
| `--no-color` | `false` | Disable ANSI colors in terminal output |
| `--user-agent` | `GoSentinel/1.0 ...` | Custom `User-Agent` header |

---

## Example Terminal Output

Generated by running GoSentinel against an ephemeral local HTTP-to-HTTPS demo server (certificate expiring in 20 days, partial security headers, and a `session_id` cookie missing `Secure` and `SameSite`):

```text
========================================================================
  GoSentinel - HTTP Security & TLS Configuration Audit Report
========================================================================

SCAN OVERVIEW
  Target URL       : http://127.0.0.1:18022/
  Final URL        : https://127.0.0.1:18021/
  Started (UTC)    : 2026-12-29 06:13:36 UTC
  Completed (UTC)  : 2026-12-29 06:13:36 UTC
  Duration         : 11 ms
  HTTP Status      : 200 OK (HTTP/1.1)
  HTTPS Available  : Yes
  HTTP->HTTPS Redir: Yes (301 -> https://127.0.0.1:18021/)
  Tool Version     : GoSentinel 1.0.0 (schema v1.0)

REDIRECT CHAIN (TARGET)
  1. [301] http://127.0.0.1:18022/ -> https://127.0.0.1:18021/
  2. [200] https://127.0.0.1:18021/ (final)

TLS & CERTIFICATE SUMMARY (OBSERVED)
  Endpoint         : https://127.0.0.1:18021/
  Observed Protocol: TLS 1.3
  Observed Cipher  : TLS_AES_128_GCM_SHA256
  Chain Verified   : Yes
  Hostname Valid   : Yes
  Inspection Mode  : verified
  Subject          : CN=demo.local
  Issuer           : CN=GoSentinel Demo Root CA
  Valid From       : 2026-12-28 06:13:36 UTC
  Valid Until      : 2027-01-18 06:13:36 UTC (19 days remaining)
  Key / Signature  : ECDSA (256 bits) / ECDSA-SHA256
  Not tested by single passive handshake:
    - Full enumeration of all supported TLS protocol versions (only negotiated version observed)
    - Full enumeration of all supported cipher suites (only negotiated cipher observed)
    - Certificate revocation status (OCSP / CRL / OCSP Stapling)
    - Active protocol vulnerability probing (e.g., Heartbleed, POODLE, BEAST, ROBOT)
    - Certificate Transparency (CT) log verification

COOKIES OBSERVED (VALUES REDACTED)
  - session_id               Secure=false HttpOnly=true  SameSite=omitted  (session)

FINDINGS SUMMARY
  Total: 11  |  Critical: 0  |  High: 0  |  Medium: 4  |  Low: 3  |  Info: 4
```

See the full JSON output generated from the same scan in [examples/sample-report.json](examples/sample-report.json).

---

## Severity Definitions & Detection Methodology

See [docs/detection-rules.md](docs/detection-rules.md) for the complete rule catalog, context-aware severity rubric, and technical references.

- **Critical**: Reserved for extreme, directly exploitable flaws; passive header/TLS checks do not assign Critical automatically.
- **High**: Clear transport/identity failure (expired, self-signed, untrusted, or hostname-mismatched cert; TLS 1.0/1.1; SHA-1/MD5 cert signature; RSA < 2048 bits; HTTPS-to-HTTP downgrade; HTTPS unavailable).
- **Medium**: Important defense-in-depth or transport weakness (missing HSTS/CSP, unsafe CSP script directives, HTTP not redirecting to HTTPS, redirect loop, insecure cipher suite, missing `Secure`/`HttpOnly` on likely sensitive cookies, `SameSite=None` without `Secure`).
- **Low**: Hardening gaps (`X-Content-Type-Options`, `X-Frame-Options` without CSP `frame-ancestors`, `Referrer-Policy`, short HSTS `max-age`, missing `SameSite` on likely sensitive cookies, redirect limit exceeded).
- **Informational**: Best-practice or context-dependent notes (`Permissions-Policy`, COOP/CORP/COEP, HSTS `includeSubDomains`, unreachable HTTP port 80 while HTTPS works).

## Documentation

- [Architecture Overview](docs/architecture.md)
- [Detection Rules & Severity Rubric](docs/detection-rules.md)
- [JSON Report Schema](docs/report-schema.md)
- [User Guide & Troubleshooting](docs/user-guide.md)

## Known Limitations

- Performs a **single passive TLS handshake**; it does not enumerate every TLS version or cipher suite supported by a server.
- Does not check OCSP/CRL revocation status or Certificate Transparency (CT) logs.
- Evaluates one `GET` response (no crawling, JavaScript execution, or authenticated workflows).
- Does not probe for active vulnerabilities (XSS, SQLi, SSRF, Heartbleed, POODLE, BEAST, etc.).
- Cookie sensitivity is estimated from cookie names and should be reviewed against the application's actual logic.

## Testing

All automated tests run locally without internet access using `httptest` and dynamically generated ECDSA certificates:

```bash
go vet ./...
go test -v ./...
go test -race ./...   # Requires CGO/gcc (runs automatically in Linux CI)
```

## Docker Usage

Build the multi-stage non-root container image:

```bash
docker build -t gosentinel:1.0.0 .
```

Run a scan inside Docker:

```bash
docker run --rm gosentinel:1.0.0 scan --url https://example.com
```

Save a JSON report to the host directory:

```bash
docker run --rm -v "$(pwd)/reports:/reports" gosentinel:1.0.0 \
  scan --url https://example.com --format json --output /reports/example.json
```

## Ethical Usage Disclaimer

GoSentinel is provided strictly for **educational purposes and authorized security assessments**. Never scan targets without the owner's explicit permission. The authors assume no responsibility for misuse or unauthorized activity.

## Future Improvements

- Optional HTML or Markdown report exporter.
- Batch target scanning from a file with bounded worker pool and rate limiting.
- Baseline diff mode (`--baseline report.json`) for CI regression gating.
- Optional SARIF output format for GitHub Code Scanning integration.
- Security.txt (`/.well-known/security.txt`) passive presence check.

## License

Released under the [MIT License](LICENSE).
