# GoSentinel User Guide

> **Authorization Notice:** Only run GoSentinel against websites and web applications that you own or have explicit written authorization to assess.

## Commands

```text
gosentinel scan --url <http(s)://target> [options]
gosentinel version
gosentinel help
```

## `scan` Flags

| Flag | Default | Description |
| --- | --- | --- |
| `--url` | *(required)* | Target HTTP or HTTPS URL (embedded credentials are rejected). |
| `--format` | `terminal` | Report format: `terminal` or `json`. |
| `--output` | *(stdout)* | Optional file path to save the generated report (creates parent directories automatically). |
| `--timeout` | `10s` | Per-request and TLS handshake timeout (Go duration syntax, e.g. `15s`). |
| `--max-redirects` | `10` | Maximum redirect hops to follow (`0`–`30`). |
| `--allow-private` | `false` | Permits auditing loopback, RFC 1918, or link-local addresses for **authorized local/lab testing only**. |
| `--no-color` | `false` | Disables ANSI escape sequences in terminal reports (also honors `NO_COLOR`). |
| `--user-agent` | `GoSentinel/1.0 ...` | Custom `User-Agent` header sent on HTTP requests. |

## Exit Codes

| Code | Meaning |
| --- | --- |
| `0` | Scan completed (findings may still be present; inspect report summary). |
| `1` | Runtime error or target completely unreachable (neither HTTP nor TLS succeeded). |
| `2` | Invalid CLI usage, unknown command, missing/invalid URL, or invalid flag value. |

## Common Examples

### Basic terminal audit

```bash
gosentinel scan --url https://example.com
```

### Pretty-printed JSON to stdout

```bash
gosentinel scan --url https://example.com --format json
```

### Save JSON report to a file with custom timeout

```bash
gosentinel scan --url https://example.com --format json --output reports/example.json --timeout 15s
```

### Local lab target (explicit opt-in)

```bash
gosentinel scan --url http://127.0.0.1:8080 --allow-private
```

## Troubleshooting

| Issue | Explanation & Fix |
| --- | --- |
| `address blocked by private-network safety policy` | By default, GoSentinel refuses loopback/private/link-local IPs to protect internal networks. Use `--allow-private` only for authorized local or lab environments. |
| `missing scheme (use http:// or https://)` | Include the scheme explicitly, e.g. `https://example.com` instead of `example.com`. |
| `Chain Verified: No` with `Inspection Mode: verified-failed-metadata-only` | The strict verified handshake failed. GoSentinel kept verification marked failed and performed a read-only metadata fetch so you can see why (expired cert, hostname mismatch, or self-signed/untrusted CA). |
| `http-redirect-probe` in `Skipped Checks` | When scanning a non-standard HTTPS port (e.g. `:8443`), GoSentinel skips probing default port 80 so it does not hit an unrelated service. |
