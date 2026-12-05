// @spec system-kensa-evidence-key

package server

import (
	"net/http"
	"testing"
)

// @ac AC-08
// With remediation refused for an unusable signing key, the plan preview the
// server was given still answers live: getRemediationPlan returns the plan.
// (The composition that keeps the preview wired is tested in internal/kensa;
// the process-level check is in packaging/tests/evidencekey.)
func TestAPI_RemediationPlan_LiveWhileRemediationRefused(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-08", func(t *testing.T) {
		url, id, srv := planFixture(t)
		var calls int
		srv.WithRemediationPlan(livePlan(&calls)).WithRemediationPlanUnavailable("")
		r := getPlanAs(t, url, id)
		if r.status != http.StatusOK || calls != 1 {
			t.Fatalf("status %d after %d plan calls, want 200 from one live call", r.status, calls)
		}
		wantField(t, r.fields, "rule_id", "string", "etc-group-backup-permissions")
		wantField(t, r.fields, "steps", "array", nil)
	})
}
