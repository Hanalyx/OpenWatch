package kensa

import (
	"errors"
	"slices"
	"sort"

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
// the capped inputs that no rule's evidence names, sorted. An unattributed
// input was consumed where no verdict records it (detection, or a skip
// decision), so the caller fails the scan.
func applyOutputCaps(raw *kensaapi.ScanResult, capped map[string]bool) (map[string][]OutputCapOverride, []string) {
	overrides := map[string][]OutputCapOverride{}
	if raw != nil && len(capped) != 0 {
		for i := range raw.Outcomes {
			o := &raw.Outcomes[i]
			var hit []string
			for _, ev := range o.Evidence {
				if k := readHash([]byte(ev.Command)); capped[k] && !slices.Contains(hit, k) {
					hit = append(hit, k)
				}
			}
			if len(hit) == 0 {
				continue
			}
			for _, k := range hit {
				overrides[k] = append(overrides[k], OutputCapOverride{RuleID: o.RuleID, Original: string(o.Status), Override: string(kensaapi.ComplianceError)})
			}
			o.Status = kensaapi.ComplianceError
			o.Err = errors.Join(ErrScanOutputCap, o.Err)
		}
	}
	var unattributed []string
	for k := range capped {
		if len(overrides[k]) == 0 {
			unattributed = append(unattributed, k)
		}
	}
	sort.Strings(unattributed)
	return overrides, unattributed
}
