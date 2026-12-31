// Package reporter renders GoSentinel scan reports for terminals and JSON.
package reporter

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/gosentinel/gosentinel/internal/models"
)

// WriteJSON serializes report as pretty-printed JSON with a stable schema.
func WriteJSON(w io.Writer, report *models.ScanReport) error {
	if report == nil {
		return fmt.Errorf("cannot write nil scan report")
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(report); err != nil {
		return fmt.Errorf("failed to encode JSON report: %w", err)
	}
	return nil
}
