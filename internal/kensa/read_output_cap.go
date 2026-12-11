package kensa

import (
	"encoding/json"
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
var scanReadStdoutCap uint32 = 4 << 20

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

// applyOutputCaps applies this scan's capped inputs to its result and records
// each override on the capped command's full ledger entry.
func (s *readOperationState) applyOutputCaps(raw *kensaapi.ScanResult) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.capped) == 0 {
		return nil
	}
	overrides, unattributed := applyOutputCaps(raw, s.capped)
	for i := range s.diagnostic.Ledger {
		v := &s.diagnostic.Ledger[i]
		list := overrides[v.InputSHA256]
		if v.Reason != "output_cap" || len(list) == 0 || len(v.Overrides) != 0 || v.OverridesDropped != 0 {
			continue
		}
		// Overrides share the full entries' byte budget, so the stored
		// diagnostic stays under its 1 MiB check; past it only the count
		// is kept.
		raw, e := json.Marshal(list)
		if e == nil && s.scanLedger.bytes+len(raw) <= scanFullEntryBytes {
			s.scanLedger.bytes += len(raw)
			v.Overrides = append([]OutputCapOverride(nil), list...)
		} else {
			v.OverridesDropped = len(list)
		}
	}
	return unattributed
}
