package retention

import "testing"

// @spec system-retention-sweeper
// @ac AC-19
func TestScanReceiptRetentionAndHead(t *testing.T) {
	t.Run("system-retention-sweeper/AC-19", func(t *testing.T) {
		for _, table := range []string{"scan_runs", "scan_results", "scan_evidence", "job_queue", "scan_read_claims", "scan_terminal_receipts"} {
			p, ok := Lookup(table)
			if !ok || p.State != StateUndecided || p.Eligible() || p.TTLColumn != "" || p.Grace != 0 {
				t.Errorf("%s must have no deletion policy: %+v found=%v", table, p, ok)
			}
		}
		p, ok := Lookup("scan_read_heads")
		if !ok || p.State != StateNever || p.Eligible() {
			t.Fatalf("heads must never reset: %+v found=%v", p, ok)
		}
	})
}
