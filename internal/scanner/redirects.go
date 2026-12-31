package scanner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/gosentinel/gosentinel/internal/config"
	"github.com/gosentinel/gosentinel/internal/models"
)

// TraceResult contains the outcome of following a URL's redirect chain.
type TraceResult struct {
	Chain           []models.RedirectHop
	FinalURL        string
	FinalResponse   *http.Response
	RedirectLoop    bool
	LimitExceeded   bool
	SchemeDowngrade bool
}

// TraceRedirects sends GET requests hop-by-hop up to maxRedirects, recording
// each redirect, detecting loops, and spotting HTTPS-to-HTTP downgrades.
//
// The caller is responsible for closing FinalResponse.Body if non-nil.
func TraceRedirects(ctx context.Context, client *http.Client, startURL string, maxRedirects int, userAgent string) (TraceResult, error) {
	result := TraceResult{
		FinalURL: startURL,
	}

	visited := make(map[string]bool)
	current := startURL

	for step := 0; step <= maxRedirects; step++ {
		canonical := canonicalizeURLForLoop(current)
		if visited[canonical] {
			result.RedirectLoop = true
			result.FinalURL = current
			return result, nil
		}
		visited[canonical] = true

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, current, nil)
		if err != nil {
			return result, fmt.Errorf("failed to build request for %q: %w", current, err)
		}
		req.Header.Set("User-Agent", userAgent)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")

		resp, err := client.Do(req)
		if err != nil {
			return result, err
		}

		loc := strings.TrimSpace(resp.Header.Get("Location"))
		isRedirect := isRedirectStatus(resp.StatusCode) && loc != ""

		result.Chain = append(result.Chain, models.RedirectHop{
			URL:        current,
			StatusCode: resp.StatusCode,
			Location:   loc,
		})
		result.FinalURL = current

		if !isRedirect {
			// Drain a bounded amount before returning so the caller can inspect
			// headers/cookies while never buffering unbounded response bodies.
			_, _ = io.CopyN(io.Discard, resp.Body, config.MaxResponseBodySize)
			_ = resp.Body.Close()
			result.FinalResponse = resp
			return result, nil
		}

		// Close intermediate redirect body immediately to avoid leaking sockets.
		_, _ = io.CopyN(io.Discard, resp.Body, 4096)
		_ = resp.Body.Close()

		// Resolve relative Location values against the current URL.
		currParsed, err := url.Parse(current)
		if err != nil {
			return result, fmt.Errorf("invalid current URL %q: %w", current, err)
		}
		locParsed, err := url.Parse(loc)
		if err != nil {
			return result, fmt.Errorf("invalid redirect Location %q from %q: %w", loc, current, err)
		}
		nextParsed := currParsed.ResolveReference(locParsed)
		nextParsed.Fragment = ""
		nextParsed.RawFragment = ""

		nextScheme := strings.ToLower(nextParsed.Scheme)
		if nextScheme != "http" && nextScheme != "https" {
			return result, fmt.Errorf("redirect target uses unsupported scheme %q", nextParsed.Scheme)
		}
		nextParsed.Scheme = nextScheme

		if strings.ToLower(currParsed.Scheme) == "https" && nextScheme == "http" {
			result.SchemeDowngrade = true
		}

		if step == maxRedirects {
			result.LimitExceeded = true
			result.FinalURL = nextParsed.String()
			return result, nil
		}

		current = nextParsed.String()
	}

	result.LimitExceeded = true
	return result, nil
}

func isRedirectStatus(code int) bool {
	switch code {
	case http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusSeeOther,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect:
		return true
	default:
		return false
	}
}

func canonicalizeURLForLoop(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Host = strings.ToLower(u.Host)
	u.Fragment = ""
	if u.Path == "" {
		u.Path = "/"
	}
	return u.String()
}
