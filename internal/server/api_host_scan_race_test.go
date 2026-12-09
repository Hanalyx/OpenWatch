// @spec api-host-scan
//
// AC-10: the single-host enqueue path and postHostsScan share one locked
// enqueue, so concurrent requests leave one run per idle host.
// bugs/OW-OW-176. The race helper is in api_host_selection_scan_test.go.
package server

import "testing"

// @ac AC-10
func TestHostScan_ConcurrentRequestsEnqueueOnce(t *testing.T) {
	t.Run("api-host-scan/AC-10", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			kinds [2]raceKind
		}{
			{"two_singles", [2]raceKind{raceSingle, raceSingle}},
			{"single_and_selection", [2]raceKind{raceSingle, raceSelection}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				url, pool := stoppedWorkerServer(t)
				broken := runEnqueueRace(t, url, pool, "race-"+tc.name[:6], tc.kinds)
				t.Logf("%s: %d of %d repetitions broke single-flight", tc.name, broken, raceRepetitions)
				if n := settledAuditCount(t, pool,
					`SELECT count(*) FROM audit_events WHERE action = 'scan.queued'`); n != raceRepetitions {
					t.Errorf("scan.queued events = %d, want %d (one per repetition)", n, raceRepetitions)
				}
			})
		}
	})
}
