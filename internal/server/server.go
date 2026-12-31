// Package server implements GoSentinel's local web UI and JSON API mode.
// It uses only the Go standard library and embeds its static frontend assets
// so the compiled binary remains completely self-contained.
package server

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gosentinel/gosentinel/internal/analyzer"
	"github.com/gosentinel/gosentinel/internal/config"
	"github.com/gosentinel/gosentinel/internal/models"
	"github.com/gosentinel/gosentinel/internal/scanner"
)

//go:embed static/*
var embeddedStatic embed.FS

const (
	maxRequestBodyBytes = 64 << 10 // 64 KiB
	maxConcurrentScans  = 4
	maxHistoryEntries   = 15
)

// Options configures the GoSentinel web server.
type Options struct {
	Host            string
	Port            int
	DefaultTimeout  time.Duration
	DefaultMaxRedir int
	AllowPrivate    bool
	Version         string
}

// Server serves the interactive web dashboard and passive scan API.
type Server struct {
	opts       Options
	staticFS   fs.FS
	sampleJSON []byte
	scanSlots  chan struct{}

	mu      sync.RWMutex
	nextID  int
	history []historyEntry
}

type historyEntry struct {
	ID      string             `json:"id"`
	Summary historySummary     `json:"summary"`
	Report  *models.ScanReport `json:"report"`
}

type historySummary struct {
	ID         string                 `json:"id"`
	TargetURL  string                 `json:"target_url"`
	FinalURL   string                 `json:"final_url,omitempty"`
	StartedAt  time.Time              `json:"started_at"`
	DurationMs int64                  `json:"duration_ms"`
	StatusCode int                    `json:"status_code"`
	Counts     models.SeveritySummary `json:"counts"`
}

type scanRequest struct {
	URL          string `json:"url"`
	Timeout      string `json:"timeout,omitempty"`
	MaxRedirects *int   `json:"max_redirects,omitempty"`
	AllowPrivate bool   `json:"allow_private,omitempty"`
}

type apiError struct {
	Error string `json:"error"`
}

// New creates a configured Server ready to handle HTTP requests.
func New(opts Options) (*Server, error) {
	if opts.DefaultTimeout <= 0 {
		opts.DefaultTimeout = config.DefaultTimeout
	}
	if opts.DefaultMaxRedir <= 0 {
		opts.DefaultMaxRedir = config.DefaultMaxRedirects
	}
	if strings.TrimSpace(opts.Version) == "" {
		opts.Version = "1.0.0"
	}

	sub, err := fs.Sub(embeddedStatic, "static")
	if err != nil {
		return nil, fmt.Errorf("load embedded static assets: %w", err)
	}

	sample, err := fs.ReadFile(sub, "sample-report.json")
	if err != nil {
		return nil, fmt.Errorf("load embedded sample report: %w", err)
	}

	return &Server{
		opts:       opts,
		staticFS:   sub,
		sampleJSON: sample,
		scanSlots:  make(chan struct{}, maxConcurrentScans),
	}, nil
}

// Handler returns the HTTP handler with hardened security headers applied.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/sample", s.handleSample)
	mux.HandleFunc("GET /api/history", s.handleHistoryList)
	mux.HandleFunc("GET /api/history/{id}", s.handleHistoryGet)
	mux.HandleFunc("POST /api/scan", s.handleScan)
	mux.Handle("GET /", s.handleStatic())
	return withSecurityHeaders(mux)
}

// Address returns the host:port string for binding.
func (s *Server) Address() string {
	return fmt.Sprintf("%s:%d", s.opts.Host, s.opts.Port)
}

func (s *Server) handleStatic() http.Handler {
	fileServer := http.FileServer(http.FS(s.staticFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Prevent exposing raw JSON file directly except via /api/sample.
		if r.URL.Path == "/sample-report.json" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/" {
			w.Header().Set("Cache-Control", "no-store")
		}
		fileServer.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":             "ok",
		"tool":               "GoSentinel",
		"version":            s.opts.Version,
		"allow_private_mode": s.opts.AllowPrivate,
		"default_timeout":    s.opts.DefaultTimeout.String(),
		"default_redirects":  s.opts.DefaultMaxRedir,
	})
}

func (s *Server) handleSample(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.sampleJSON)
}

func (s *Server) handleHistoryList(w http.ResponseWriter, _ *http.Request) {
	s.mu.RLock()
	items := make([]historySummary, 0, len(s.history))
	for i := len(s.history) - 1; i >= 0; i-- {
		items = append(items, s.history[i].Summary)
	}
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
	})
}

func (s *Server) handleHistoryGet(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, apiError{Error: "missing scan id"})
		return
	}

	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, entry := range s.history {
		if entry.ID == id {
			writeJSON(w, http.StatusOK, entry.Report)
			return
		}
	}
	writeJSON(w, http.StatusNotFound, apiError{Error: "scan report not found"})
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodyBytes)
	defer r.Body.Close()

	var req scanRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if errors.Is(err, io.EOF) {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "request body is required"})
			return
		}
		writeJSON(w, http.StatusBadRequest, apiError{Error: fmt.Sprintf("invalid JSON request: %v", err)})
		return
	}

	cfg := config.DefaultScanConfig()
	cfg.TargetURL = req.URL
	cfg.Timeout = s.opts.DefaultTimeout
	cfg.MaxRedirects = s.opts.DefaultMaxRedir
	cfg.Format = config.FormatJSON

	if strings.TrimSpace(req.Timeout) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(req.Timeout))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, apiError{Error: fmt.Sprintf("invalid timeout %q: use values like 5s or 15s", req.Timeout)})
			return
		}
		if d > 60*time.Second {
			writeJSON(w, http.StatusBadRequest, apiError{Error: "timeout cannot exceed 60s in web mode"})
			return
		}
		cfg.Timeout = d
	}

	if req.MaxRedirects != nil {
		cfg.MaxRedirects = *req.MaxRedirects
	}

	// Enforce server-side private-network policy: clients can only opt into
	// scanning private/loopback targets when the server itself was started
	// with --allow-private.
	if req.AllowPrivate && !s.opts.AllowPrivate {
		writeJSON(w, http.StatusForbidden, apiError{
			Error: "private/local scanning is disabled; restart the server with 'gosentinel serve --allow-private' for authorized lab targets",
		})
		return
	}
	cfg.AllowPrivate = req.AllowPrivate && s.opts.AllowPrivate

	if err := cfg.Validate(); err != nil {
		writeJSON(w, http.StatusBadRequest, apiError{Error: err.Error()})
		return
	}

	// Bounded concurrency guard.
	select {
	case s.scanSlots <- struct{}{}:
		defer func() { <-s.scanSlots }()
	default:
		writeJSON(w, http.StatusTooManyRequests, apiError{Error: "too many concurrent scans in progress; please try again shortly"})
		return
	}

	overallTimeout := cfg.Timeout * 3
	if overallTimeout < cfg.Timeout {
		overallTimeout = cfg.Timeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), overallTimeout)
	defer cancel()

	report := scanner.Run(ctx, cfg, s.opts.Version)
	analyzer.Analyze(report)

	id := s.saveHistory(report)
	w.Header().Set("X-GoSentinel-Scan-ID", id)
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) saveHistory(report *models.ScanReport) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.nextID++
	id := fmt.Sprintf("scan-%d", s.nextID)
	entry := historyEntry{
		ID: id,
		Summary: historySummary{
			ID:         id,
			TargetURL:  report.Target.InputURL,
			FinalURL:   report.Target.FinalURL,
			StartedAt:  report.Metadata.StartedAt,
			DurationMs: report.Metadata.DurationMs,
			StatusCode: report.HTTP.StatusCode,
			Counts:     report.Summary,
		},
		Report: report,
	}
	s.history = append(s.history, entry)
	if len(s.history) > maxHistoryEntries {
		s.history = s.history[len(s.history)-maxHistoryEntries:]
	}
	return id
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

// withSecurityHeaders applies strict, self-hosted security headers to GoSentinel's
// own HTTP responses so the dashboard itself sets a strong security example.
func withSecurityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Cross-Origin-Embedder-Policy", "require-corp")
		next.ServeHTTP(w, r)
	})
}
