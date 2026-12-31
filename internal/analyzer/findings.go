package analyzer

import (
	"fmt"
	"sort"

	"github.com/gosentinel/gosentinel/internal/models"
)

// Analyze runs all detection rule groups against report, assigns deterministic
// finding IDs, sorts findings by severity (highest first), and updates the
// report's severity summary.
func Analyze(report *models.ScanReport) {
	if report == nil {
		return
	}

	var findings []models.Finding
	findings = append(findings, evaluateRedirects(report)...)
	findings = append(findings, evaluateTLS(report)...)
	findings = append(findings, evaluateHeaders(report)...)
	findings = append(findings, evaluateCookies(report)...)

	// Sort deterministically: highest severity first, then category, rule ID, and title.
	sort.SliceStable(findings, func(i, j int) bool {
		ri := findings[i].Severity.Rank()
		rj := findings[j].Severity.Rank()
		if ri != rj {
			return ri > rj
		}
		if findings[i].Category != findings[j].Category {
			return findings[i].Category < findings[j].Category
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].Title < findings[j].Title
	})

	// Assign sequential unique IDs after sorting so output stays reproducible.
	for i := range findings {
		findings[i].ID = fmt.Sprintf("GS-%03d", i+1)
	}

	report.Findings = findings
	report.Summary = Summarize(findings)
}
