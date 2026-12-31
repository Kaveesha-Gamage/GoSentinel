package scanner

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/gosentinel/gosentinel/internal/models"
)

// sensitiveCookieKeywords help identify cookies that are likely tied to
// authentication, sessions, or CSRF protection. This is a heuristic for
// context-aware severity classification, not proof of sensitivity.
var sensitiveCookieKeywords = []string{
	"session", "sess", "sid", "jsessionid", "phpsessid", "aspsession",
	"auth", "token", "jwt", "access", "refresh", "csrf", "xsrf", "login",
}

// ParseCookies inspects raw Set-Cookie headers from resp and returns attribute
// metadata for each cookie. Cookie values are intentionally never stored.
func ParseCookies(resp *http.Response, affectedURL string, overHTTPS bool) []models.CookieInfo {
	if resp == nil {
		return nil
	}
	rawHeaders := resp.Header.Values("Set-Cookie")
	return ParseRawSetCookies(rawHeaders, affectedURL, overHTTPS)
}

// ParseRawSetCookies parses a slice of raw Set-Cookie header values into
// CookieInfo structs without retaining cookie values.
func ParseRawSetCookies(rawHeaders []string, affectedURL string, overHTTPS bool) []models.CookieInfo {
	if len(rawHeaders) == 0 {
		return nil
	}

	cookies := make([]models.CookieInfo, 0, len(rawHeaders))
	for _, raw := range rawHeaders {
		info, ok := parseSingleSetCookie(raw, affectedURL, overHTTPS)
		if ok {
			cookies = append(cookies, info)
		}
	}
	return cookies
}

func parseSingleSetCookie(raw, affectedURL string, overHTTPS bool) (models.CookieInfo, bool) {
	parts := strings.Split(raw, ";")
	if len(parts) == 0 {
		return models.CookieInfo{}, false
	}

	// First part is "name=value". We extract only the name and drop the value.
	nameVal := strings.TrimSpace(parts[0])
	eqIdx := strings.Index(nameVal, "=")
	if eqIdx <= 0 {
		return models.CookieInfo{}, false
	}
	name := strings.TrimSpace(nameVal[:eqIdx])
	if name == "" {
		return models.CookieInfo{}, false
	}

	info := models.CookieInfo{
		Name:              name,
		SessionCookie:     true,
		LikelySensitive:   isLikelySensitiveCookie(name),
		ReturnedOverHTTPS: overHTTPS,
		AffectedURL:       affectedURL,
	}

	for _, attr := range parts[1:] {
		attr = strings.TrimSpace(attr)
		if attr == "" {
			continue
		}

		attrName, attrVal, hasVal := strings.Cut(attr, "=")
		attrName = strings.ToLower(strings.TrimSpace(attrName))
		attrVal = strings.TrimSpace(attrVal)

		switch attrName {
		case "secure":
			info.Secure = true
		case "httponly":
			info.HttpOnly = true
		case "samesite":
			info.SameSiteExplicit = true
			if hasVal {
				info.SameSite = normalizeSameSite(attrVal)
			} else {
				info.SameSite = "Invalid"
			}
		case "domain":
			info.Domain = attrVal
		case "path":
			info.Path = attrVal
		case "expires":
			if hasVal && attrVal != "" {
				info.HasExpires = true
				info.Expires = attrVal
				info.SessionCookie = false
			}
		case "max-age":
			if hasVal {
				if seconds, err := strconv.Atoi(attrVal); err == nil {
					info.HasMaxAge = true
					info.MaxAge = seconds
					info.SessionCookie = false
				}
			}
		}
	}

	return info, true
}

func normalizeSameSite(val string) string {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "strict":
		return "Strict"
	case "lax":
		return "Lax"
	case "none":
		return "None"
	default:
		return val
	}
}

func isLikelySensitiveCookie(name string) bool {
	lower := strings.ToLower(name)
	for _, kw := range sensitiveCookieKeywords {
		if strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
