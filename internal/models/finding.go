// Package models defines the core data structures shared across GoSentinel's
// scanners, analyzer, and reporters.
package models

// Severity classifies the relative risk of a security finding.
type Severity string

const (
	SeverityInformational Severity = "Informational"
	SeverityLow           Severity = "Low"
	SeverityMedium        Severity = "Medium"
	SeverityHigh          Severity = "High"
	SeverityCritical      Severity = "Critical"
)

// Rank returns a numeric ordering where higher values represent greater risk.
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 5
	case SeverityHigh:
		return 4
	case SeverityMedium:
		return 3
	case SeverityLow:
		return 2
	case SeverityInformational:
		return 1
	default:
		return 0
	}
}

// Confidence indicates how certain GoSentinel is about a reported finding.
type Confidence string

const (
	ConfidenceLow    Confidence = "Low"
	ConfidenceMedium Confidence = "Medium"
	ConfidenceHigh   Confidence = "High"
)

// Finding categories used for grouping and reporting.
const (
	CategoryHeaders   = "HTTP Security Headers"
	CategoryTLS       = "TLS & Certificate"
	CategoryCookies   = "Cookies"
	CategoryRedirects = "HTTP/HTTPS Behavior"
)

// Finding represents a single security observation or misconfiguration.
type Finding struct {
	ID          string     `json:"id"`
	RuleID      string     `json:"rule_id"`
	Title       string     `json:"title"`
	Category    string     `json:"category"`
	Severity    Severity   `json:"severity"`
	Description string     `json:"description"`
	Evidence    string     `json:"evidence"`
	Impact      string     `json:"impact"`
	Remediation string     `json:"remediation"`
	AffectedURL string     `json:"affected_url"`
	Confidence  Confidence `json:"confidence"`
	References  []string   `json:"references,omitempty"`
}

// SeveritySummary counts findings across every severity level.
type SeveritySummary struct {
	Total         int `json:"total"`
	Critical      int `json:"critical"`
	High          int `json:"high"`
	Medium        int `json:"medium"`
	Low           int `json:"low"`
	Informational int `json:"informational"`
}
