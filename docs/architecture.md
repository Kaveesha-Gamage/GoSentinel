# GoSentinel Architecture

GoSentinel is organized as a modular, zero-dependency Go CLI application that separates **scanning** (observation), **analysis** (risk evaluation), and **reporting** (presentation).

## Component Architecture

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

## Scan Workflow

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

## Package Responsibilities

| Package | Purpose |
| --- | --- |
| `cmd/gosentinel` | Minimal entry point that invokes `cli.Run` and passes the exit code to `os.Exit`. |
| `internal/config` | Safe defaults, exit codes, CLI configuration struct, and strict HTTP/HTTPS URL validation. |
| `internal/models` | Shared structs (`ScanReport`, `Finding`, `Severity`, `TLSInfo`, `CookieInfo`, `RedirectInfo`). |
| `internal/scanner` | Passive network modules (`netguard`, `client`, `redirects`, `headers`, `cookies`, `tls`, `orchestrator`). |
| `internal/analyzer` | Centralized rule engine that classifies findings by severity, assigns deterministic IDs, and summarizes counts. |
| `internal/reporter` | Clean terminal formatter (ANSI optional) and stable JSON encoder. |
| `internal/cli` | Standard-library `flag` subcommand routing (`scan`, `version`, `help`) and file output handling. |

## Key Design Decisions

1. **Zero external dependencies**: Using only the Go standard library reduces supply-chain risk, keeps builds fast and reproducible, simplifies cross-compilation (`CGO_ENABLED=0`), and makes the codebase approachable for Go learners.
2. **Dial-time SSRF protection**: `SafeDialContext` validates resolved IPs immediately before `dialer.DialContext` connects to the validated IP literal, mitigating DNS rebinding and blocking private/loopback/link-local ranges unless `--allow-private` is explicitly passed.
3. **Strict TLS verification by default**: GoSentinel always performs a verified TLS handshake first. Only when certificate verification fails does it perform a secondary read-only handshake to extract certificate metadata (expiry, issuer, SANs) so reports explain *why* verification failed—without ever marking an invalid certificate as verified.
4. **Sensitive data redaction**: Cookie values and sensitive headers (`Set-Cookie`, `Cookie`, `Authorization`, `Proxy-Auth`) are excluded from raw header maps and reports.
5. **Separation of concerns**: Scanners collect facts; `analyzer` judges risk; `reporter` formats output. Every layer can be unit-tested independently.
