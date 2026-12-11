package kensa

import (
	"errors"

	kensaapi "github.com/Hanalyx/kensa/api"
)

// ErrScanOutputCap is a scan command whose output exceeded the scan cap. It
// errors the rules that ran the command and never latches the scan.
var ErrScanOutputCap = errors.New("kensa: scan command output exceeded the cap")

// scanReadStdoutCap bounds one scan command's stdout. Provisional until the
// lab maximum is measured; the criterion records the measured value.
var scanReadStdoutCap = 4 << 20

// OutputCapOverride records one rule whose verdict OpenWatch replaced with an
// error because a command it ran exceeded the scan output cap.
type OutputCapOverride struct {
	RuleID   string `json:"rule_id"`
	Original string `json:"original"`
	Override string `json:"override"`
}

// applyOutputCaps turns every rule whose evidence ran a capped input into an
// error, so a truncated observation never shapes a verdict. capped holds the
// SHA-256 hex of each capped input. It returns the overrides per input, and
// the capped inputs that no rule's evidence names. Not implemented yet.
func applyOutputCaps(raw *kensaapi.ScanResult, capped map[string]bool) (map[string][]OutputCapOverride, []string) {
	return nil, nil
}
