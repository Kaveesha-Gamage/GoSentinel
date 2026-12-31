package scanner

import (
	"net/http"
	"strings"

	"github.com/gosentinel/gosentinel/internal/models"
)

// sensitiveHeaders are excluded from the generic response_headers map in
// reports so tokens or cookies are never accidentally exposed.
var sensitiveHeaders = map[string]bool{
	"set-cookie":    true,
	"cookie":        true,
	"authorization": true,
	"proxy-auth":    true,
}

// ExtractHTTPInfo copies safe response headers and populates the structured
// SecurityHeaders snapshot used by the analyzer package.
func ExtractHTTPInfo(resp *http.Response, inspectedURL string) models.HTTPInfo {
	info := models.HTTPInfo{
		InspectedURL:    inspectedURL,
		ResponseHeaders: make(map[string]string),
	}
	if resp == nil {
		return info
	}

	info.StatusCode = resp.StatusCode
	info.StatusText = resp.Status
	info.Protocol = resp.Proto

	for key, values := range resp.Header {
		lower := strings.ToLower(key)
		if sensitiveHeaders[lower] {
			continue
		}
		info.ResponseHeaders[lower] = strings.Join(values, ", ")
	}

	info.SecurityHeaders = ExtractSecurityHeaders(resp.Header)
	return info
}

// ExtractSecurityHeaders captures the presence and raw value(s) of the nine
// tracked HTTP security headers.
func ExtractSecurityHeaders(h http.Header) models.HeaderSnapshot {
	return models.HeaderSnapshot{
		StrictTransportSecurity: captureHeader(h, "Strict-Transport-Security"),
		ContentSecurityPolicy:   captureHeader(h, "Content-Security-Policy"),
		XContentTypeOptions:     captureHeader(h, "X-Content-Type-Options"),
		XFrameOptions:           captureHeader(h, "X-Frame-Options"),
		ReferrerPolicy:          captureHeader(h, "Referrer-Policy"),
		PermissionsPolicy:       captureHeader(h, "Permissions-Policy"),
		CrossOriginOpenerPolicy: captureHeader(h, "Cross-Origin-Opener-Policy"),
		CrossOriginResourcePol:  captureHeader(h, "Cross-Origin-Resource-Policy"),
		CrossOriginEmbedderPol:  captureHeader(h, "Cross-Origin-Embedder-Policy"),
	}
}

func captureHeader(h http.Header, canonicalName string) models.HeaderEntry {
	entry := models.HeaderEntry{
		Name: canonicalName,
	}
	if h == nil {
		return entry
	}
	vals := h.Values(canonicalName)
	if len(vals) == 0 {
		return entry
	}

	cleaned := make([]string, 0, len(vals))
	for _, v := range vals {
		t := strings.TrimSpace(v)
		if t != "" {
			cleaned = append(cleaned, t)
		}
	}
	if len(cleaned) == 0 {
		return entry
	}

	entry.Present = true
	entry.Values = cleaned
	entry.Value = strings.Join(cleaned, "; ")
	return entry
}
