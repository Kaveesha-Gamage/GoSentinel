# JSON Report Schema (`schema_version: "1.0"`)

GoSentinel produces stable, indented JSON reports when invoked with `--format json`.

## Top-Level Structure

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | `string` | Currently `"1.0"`. |
| `metadata` | `object` | Tool name, version, UTC start/completion timestamps, duration in ms. |
| `target` | `object` | Input URL, parsed scheme/host/port, final resolved URL, HTTP/HTTPS availability. |
| `http` | `object` | Final response status code/text, protocol, non-sensitive response headers, and `security_headers` snapshot. |
| `redirects` | `object` | HTTP-to-HTTPS probe results, target and HTTP redirect hop arrays, loop/limit/downgrade flags. |
| `tls` | `object` | Observed negotiated TLS version/cipher/ALPN, verification status, `inspection_mode`, leaf `certificate`, and explicit `not_tested` list. |
| `cookies` | `array` | Per-cookie attribute metadata (`name`, `secure`, `http_only`, `same_site`, `same_site_explicit`, `max_age`, `expires`, `session_cookie`, `likely_sensitive`). **Cookie values are omitted.** |
| `findings` | `array` | Sorted findings (highest severity first) with unique `id` (`GS-001`, ...), `rule_id`, `title`, `category`, `severity`, `description`, `evidence`, `impact`, `remediation`, `affected_url`, `confidence`, and `references`. |
| `summary` | `object` | Counts: `total`, `critical`, `high`, `medium`, `low`, `informational`. |
| `errors` | `array` (optional) | Recoverable errors encountered per component (e.g., unreachable HTTP port, blocked private IP). |
| `skipped_checks` | `array` (optional) | Checks intentionally skipped (e.g., port 80 probe on a non-standard HTTPS port). |

## Sensitive Data Handling

The following headers are excluded from `http.response_headers`:
- `set-cookie`
- `cookie`
- `authorization`
- `proxy-auth`

Cookie entries record metadata only; raw cookie values are discarded during parsing.
