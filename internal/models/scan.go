package models

import "time"

// SchemaVersion identifies the JSON report schema version.
const SchemaVersion = "1.0"

// ScanReport is the top-level result produced by a GoSentinel audit.
type ScanReport struct {
	SchemaVersion string          `json:"schema_version"`
	Metadata      ScanMetadata    `json:"metadata"`
	Target        TargetInfo      `json:"target"`
	HTTP          HTTPInfo        `json:"http"`
	Redirects     RedirectInfo    `json:"redirects"`
	TLS           TLSInfo         `json:"tls"`
	Cookies       []CookieInfo    `json:"cookies"`
	Findings      []Finding       `json:"findings"`
	Summary       SeveritySummary `json:"summary"`
	Errors        []ScanError     `json:"errors,omitempty"`
	SkippedChecks []SkippedCheck  `json:"skipped_checks,omitempty"`
}

// ScanMetadata captures timing and tooling information for reproducibility.
type ScanMetadata struct {
	ToolName    string    `json:"tool_name"`
	ToolVersion string    `json:"tool_version"`
	StartedAt   time.Time `json:"started_at"`
	CompletedAt time.Time `json:"completed_at"`
	DurationMs  int64     `json:"duration_ms"`
}

// TargetInfo identifies the requested target and the final resolved URL.
type TargetInfo struct {
	InputURL       string `json:"input_url"`
	Scheme         string `json:"scheme"`
	Host           string `json:"host"`
	Port           string `json:"port,omitempty"`
	FinalURL       string `json:"final_url,omitempty"`
	HTTPSAvailable bool   `json:"https_available"`
	HTTPAvailable  bool   `json:"http_available"`
}

// HTTPInfo holds observed HTTP response data and parsed security headers.
type HTTPInfo struct {
	InspectedURL    string            `json:"inspected_url,omitempty"`
	StatusCode      int               `json:"status_code,omitempty"`
	StatusText      string            `json:"status_text,omitempty"`
	Protocol        string            `json:"protocol,omitempty"`
	ResponseHeaders map[string]string `json:"response_headers,omitempty"`
	SecurityHeaders HeaderSnapshot    `json:"security_headers"`
}

// HeaderSnapshot records the observed values (and presence) of tracked HTTP
// security headers. Keeping raw parsed observations here separates scanning
// from security evaluation in the analyzer package.
type HeaderSnapshot struct {
	StrictTransportSecurity HeaderEntry `json:"strict_transport_security"`
	ContentSecurityPolicy   HeaderEntry `json:"content_security_policy"`
	XContentTypeOptions     HeaderEntry `json:"x_content_type_options"`
	XFrameOptions           HeaderEntry `json:"x_frame_options"`
	ReferrerPolicy          HeaderEntry `json:"referrer_policy"`
	PermissionsPolicy       HeaderEntry `json:"permissions_policy"`
	CrossOriginOpenerPolicy HeaderEntry `json:"cross_origin_opener_policy"`
	CrossOriginResourcePol  HeaderEntry `json:"cross_origin_resource_policy"`
	CrossOriginEmbedderPol  HeaderEntry `json:"cross_origin_embedder_policy"`
}

// HeaderEntry captures whether a header was returned and its value(s).
type HeaderEntry struct {
	Name    string   `json:"name"`
	Present bool     `json:"present"`
	Value   string   `json:"value,omitempty"`
	Values  []string `json:"values,omitempty"`
}

// RedirectHop records a single HTTP response inside a redirect chain.
type RedirectHop struct {
	URL        string `json:"url"`
	StatusCode int    `json:"status_code"`
	Location   string `json:"location,omitempty"`
}

// RedirectInfo captures HTTP-to-HTTPS and general redirect observations.
type RedirectInfo struct {
	HTTPRedirectsToHTTPS bool          `json:"http_redirects_to_https"`
	HTTPCheckedURL       string        `json:"http_checked_url,omitempty"`
	HTTPStatusCode       int           `json:"http_status_code,omitempty"`
	HTTPFinalURL         string        `json:"http_final_url,omitempty"`
	HTTPChain            []RedirectHop `json:"http_chain,omitempty"`
	TargetChain          []RedirectHop `json:"target_chain,omitempty"`
	FinalURL             string        `json:"final_url,omitempty"`
	RedirectLoop         bool          `json:"redirect_loop"`
	LimitExceeded        bool          `json:"limit_exceeded"`
	SchemeDowngrade      bool          `json:"scheme_downgrade"`
}

// TLSInfo records observed TLS handshake data and certificate validation state.
type TLSInfo struct {
	Checked             bool             `json:"checked"`
	CheckedURL          string           `json:"checked_url,omitempty"`
	Available           bool             `json:"available"`
	ObservedProtocol    string           `json:"observed_protocol,omitempty"`
	ObservedCipherSuite string           `json:"observed_cipher_suite,omitempty"`
	CipherInsecure      bool             `json:"cipher_insecure"`
	ALPNProtocol        string           `json:"alpn_protocol,omitempty"`
	ChainVerified       bool             `json:"chain_verified"`
	HostnameValid       bool             `json:"hostname_valid"`
	VerificationError   string           `json:"verification_error,omitempty"`
	SelfSigned          bool             `json:"self_signed"`
	InspectionMode      string           `json:"inspection_mode,omitempty"`
	Certificate         *CertificateInfo `json:"certificate,omitempty"`
	NotTested           []string         `json:"not_tested,omitempty"`
}

// CertificateInfo holds non-sensitive metadata for the peer leaf certificate.
type CertificateInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	DNSNames           []string  `json:"dns_names,omitempty"`
	IPAddresses        []string  `json:"ip_addresses,omitempty"`
	SerialNumber       string    `json:"serial_number"`
	NotBefore          time.Time `json:"not_before"`
	NotAfter           time.Time `json:"not_after"`
	DaysRemaining      int       `json:"days_remaining"`
	Expired            bool      `json:"expired"`
	NotYetValid        bool      `json:"not_yet_valid"`
	ExpiringSoon       bool      `json:"expiring_soon"`
	SignatureAlgorithm string    `json:"signature_algorithm"`
	PublicKeyAlgorithm string    `json:"public_key_algorithm"`
	PublicKeyBits      int       `json:"public_key_bits,omitempty"`
	ChainLength        int       `json:"chain_length"`
}

// CookieInfo stores attribute metadata for a single Set-Cookie header.
// Cookie values are intentionally omitted to avoid exposing sensitive tokens.
type CookieInfo struct {
	Name              string `json:"name"`
	Domain            string `json:"domain,omitempty"`
	Path              string `json:"path,omitempty"`
	Secure            bool   `json:"secure"`
	HttpOnly          bool   `json:"http_only"`
	SameSite          string `json:"same_site,omitempty"`
	SameSiteExplicit  bool   `json:"same_site_explicit"`
	HasExpires        bool   `json:"has_expires"`
	Expires           string `json:"expires,omitempty"`
	HasMaxAge         bool   `json:"has_max_age"`
	MaxAge            int    `json:"max_age,omitempty"`
	SessionCookie     bool   `json:"session_cookie"`
	LikelySensitive   bool   `json:"likely_sensitive"`
	ReturnedOverHTTPS bool   `json:"returned_over_https"`
	AffectedURL       string `json:"affected_url"`
}

// ScanError records a recoverable error encountered during a specific module.
type ScanError struct {
	Component string `json:"component"`
	Target    string `json:"target,omitempty"`
	Message   string `json:"message"`
}

// SkippedCheck documents checks that were intentionally not run.
type SkippedCheck struct {
	Component string `json:"component"`
	Reason    string `json:"reason"`
}
