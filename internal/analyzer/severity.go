// Package analyzer evaluates raw observations collected by the scanner
// package and produces structured, severity-classified security findings.
package analyzer

import "github.com/gosentinel/gosentinel/internal/models"

// Summarize computes finding counts across all severity levels.
func Summarize(findings []models.Finding) models.SeveritySummary {
	summary := models.SeveritySummary{
		Total: len(findings),
	}
	for _, f := range findings {
		switch f.Severity {
		case models.SeverityCritical:
			summary.Critical++
		case models.SeverityHigh:
			summary.High++
		case models.SeverityMedium:
			summary.Medium++
		case models.SeverityLow:
			summary.Low++
		case models.SeverityInformational:
			summary.Informational++
		}
	}
	return summary
}
