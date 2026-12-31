# Detection Rules & Severity Rubric

GoSentinel evaluates passive HTTP and TLS observations using deterministic, explainable rules. It is designed to avoid exaggerating risk and to distinguish confirmed observations from unverified assumptions.

## Severity Definitions

| Severity | Rank | Criteria |
| --- | --- | --- |
| **Critical** | 5 | Reserved for extreme, directly exploitable misconfigurations with high certainty. GoSentinel's current passive HTTP/TLS checks intentionally do not assign Critical automatically to avoid overstating configuration findings. |
| **High** | 4 | Significant transport or identity failure observed directly (e.g., unavailable HTTPS on an HTTPS target, expired/not-yet-valid/self-signed/untrusted certificate, hostname mismatch, SHA-1/MD5 signature, RSA < 2048 bits, TLS 1.0/1.1, HTTPS-to-HTTP downgrade). |
| **Medium** | 3 | Important defense-in-depth or transport weakness (e.g., missing HSTS on HTTPS, missing CSP, unsafe CSP `script-src` directives, HTTP not redirecting to HTTPS, redirect loop, missing `Secure`/`HttpOnly` on likely sensitive cookies, `SameSite=None` without `Secure`, insecure negotiated cipher suite). |
| **Low** | 2 | Hardening improvements or lower-risk gaps (e.g., missing `X-Content-Type-Options`, missing `X-Frame-Options` without CSP `frame-ancestors`, missing/permissive `Referrer-Policy`, short HSTS `max-age`, missing `SameSite` on likely sensitive cookies, redirect limit exceeded). |
| **Informational** | 1 | Context-dependent or best-practice notes (e.g., missing `Permissions-Policy`, COOP, CORP, COEP, missing `includeSubDomains` on HSTS, missing `SameSite` on non-sensitive-looking cookies, unreachable port 80 while HTTPS works). |

## HTTP Security Header Rules

| Rule ID | Check | Default Severity | Notes / Limitations |
| --- | --- | --- | --- |
| `GS-HDR-001` | Missing `Strict-Transport-Security` | Medium | Evaluated only on HTTPS responses. |
| `GS-HDR-002` | Invalid/short HSTS `max-age` or missing `includeSubDomains` | Medium / Low / Informational | Recommends ≥ 180 days (15,552,000s), ideally 1 year (31,536,000s). |
| `GS-HDR-003` | Missing `Content-Security-Policy` | Medium | Defense-in-depth against XSS and injection. |
| `GS-HDR-004` | Weak CSP directives (`'unsafe-inline'`, `'unsafe-eval'`, `*`, missing `default-src`, `http:` on HTTPS) | Medium / Low | Evaluates the first occurrence of each directive per CSP spec; does not perform full browser bypass simulation. |
| `GS-HDR-005` | Missing or non-`nosniff` `X-Content-Type-Options` | Low | Prevents MIME sniffing. |
| `GS-HDR-006` | Missing/deprecated `X-Frame-Options` | Low | Suppressed if CSP `frame-ancestors` is present (context-aware). |
| `GS-HDR-007` | Missing or `unsafe-url` `Referrer-Policy` | Low | Modern browsers default to `strict-origin-when-cross-origin`. |
| `GS-HDR-008` | Missing `Permissions-Policy` | Informational | Feature restriction hardening. |
| `GS-HDR-009` | Missing `Cross-Origin-Opener-Policy` | Informational | Window isolation; OAuth popups may need `same-origin-allow-popups`. |
| `GS-HDR-010` | Missing `Cross-Origin-Resource-Policy` | Informational | Cross-origin resource embedding control. |
| `GS-HDR-011` | Missing `Cross-Origin-Embedder-Policy` | Informational | Enables cross-origin isolation; requires careful testing with third-party assets. |

## TLS & Certificate Rules

| Rule ID | Check | Default Severity | Notes / Limitations |
| --- | --- | --- | --- |
| `GS-TLS-001` | HTTPS / TLS unavailable | High | Triggered when TLS cannot be reached on the checked HTTPS endpoint. |
| `GS-TLS-002` | Certificate expired | High | Checked against current UTC time. |
| `GS-TLS-003` | Certificate not yet valid | High | `NotBefore` is in the future. |
| `GS-TLS-004` | Certificate expiring soon | Medium (≤ 30d) / High (≤ 7d) | Helps prevent unplanned outages. |
| `GS-TLS-005` | Hostname mismatch | High | Uses Go's `x509.Certificate.VerifyHostname`. |
| `GS-TLS-006` | Self-signed certificate | High | Subject equals Issuer and self-signature verifies. |
| `GS-TLS-007` | Chain verification failure | High | Raised when verification fails for a reason other than expiry, mismatch, or self-signed cert. |
| `GS-TLS-008` | Legacy TLS protocol observed (1.0 / 1.1) | High | Only reports the *single negotiated* version. |
| `GS-TLS-009` | Legacy/insecure cipher suite observed | Medium | Cross-checked against `tls.InsecureCipherSuites()`. Only the *single negotiated* cipher is observed. |
| `GS-TLS-010` | Weak signature hash (SHA-1/MD5) or RSA key < 2048 bits | High | Inspects leaf certificate metadata. |

## Cookie Rules

Cookie values are **never** stored or logged. Sensitivity classification uses a conservative name heuristic (`session`, `sid`, `auth`, `token`, `jwt`, `csrf`, etc.) and should be interpreted in application context.

| Rule ID | Check | Default Severity | Notes / Limitations |
| --- | --- | --- | --- |
| `GS-CKI-001` | Missing `Secure` | Medium (HTTPS or sensitive-looking) / Low | Protects against plaintext transmission. |
| `GS-CKI-002` | Missing `HttpOnly` | Medium (sensitive-looking) / Low | Some JS-readable cookies (e.g., UI prefs, double-submit CSRF) intentionally omit `HttpOnly`. |
| `GS-CKI-003` | Missing explicit `SameSite` | Low (sensitive-looking) / Informational | Modern browsers default to `Lax`. |
| `GS-CKI-004` | `SameSite=None` without `Secure` | Medium | Rejected by modern browsers. |
| `GS-CKI-005` | Invalid `SameSite` value | Low | Unrecognized attribute value. |
| `GS-CKI-006` | Sensitive-looking cookie `Max-Age` > 365 days | Informational | Confidence: Low. |

## HTTP/HTTPS Redirect Behavior Rules

| Rule ID | Check | Default Severity | Notes / Limitations |
| --- | --- | --- | --- |
| `GS-RED-001` | HTTP does not redirect to HTTPS | Medium | Evaluated when plain HTTP responds without ending at HTTPS. |
| `GS-RED-002` | HTTPS-to-HTTP redirect downgrade | High | Triggered if any hop transitions from `https://` to `http://`. |
| `GS-RED-003` | Final destination uses plain HTTP | Medium | Avoids duplicating `GS-RED-001` when target itself was the HTTP probe URL. |
| `GS-RED-004` | Redirect loop detected | Medium | Detected using canonicalized visited URL set. |
| `GS-RED-005` | Redirect limit exceeded | Low | Controlled via `--max-redirects` (default 10, max 30). |
| `GS-RED-006` | Plain HTTP unreachable while HTTPS works | Informational | Generally a stricter configuration, not a vulnerability. |

## Known Limitations

- Single passive TLS handshake only: GoSentinel does **not** enumerate all supported TLS versions or cipher suites.
- Does not check certificate revocation (OCSP / CRL / Stapling) or Certificate Transparency logs.
- Only inspects the response returned by a single `GET` request (no crawling, JavaScript execution, or authenticated sessions).
- Configuration observations do not prove exploitability.
