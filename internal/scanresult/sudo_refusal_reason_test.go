package scanresult

import "testing"

// @spec system-sudo-refusal-reason
// @ac AC-03
func TestScanSummaryKeepsSudoRefusalReason(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-03", func(t *testing.T) {
		for _, reason := range []string{"sudo_password_required", "sudo_refused", "execution_not_established"} {
			got := protectedReadSummary([]byte(`{"version":1}`), "failed", reason)
			if got == nil || got.Reason != reason || got.Coverage != "unavailable" {
				t.Fatalf("%s: summary=%+v", reason, got)
			}
		}
	})
}
