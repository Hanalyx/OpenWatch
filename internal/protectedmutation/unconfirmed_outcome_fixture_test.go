//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"errors"
	"testing"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-25
// AC-25 on the protected terminal path: an errored transaction that Kensa
// could not prove left the host unchanged (HostUnchanged=false, for example a
// signing failure after apply) goes through the native conversion,
// MutationOutcome and chooseDecision to partially_applied, which offers no
// rollback and flips no rule. Finalize journals partially_applied, raises
// one failure notification, and the review note leads with the instruction
// to inspect the host, then Kensa's text. The same error with
// HostUnchanged=true is a plain failure and keeps the general note.
func TestProtectedTerminalMapsUnconfirmedErrored(t *testing.T) {
	const kensaText = "sign evidence envelope: signing key unavailable after apply"
	unconfirmedNote := "Remediation did not complete, and Kensa could not confirm the host was left unchanged. Inspect this host. Kensa reported: " + kensaText
	generalNote := "Remediation did not complete. Inspect the host. Host changes may have occurred."
	type row struct {
		unchanged   bool
		outcome     remediation.Status
		disposition string
		phase       string
		note        string
	}
	check := func(t *testing.T, tc row) {
		t.Helper()
		txn := kensaapi.TransactionResult{TransactionID: uuid.New(), Status: kensaapi.StatusErrored, HostUnchanged: tc.unchanged, Error: errors.New(kensaText)}
		f, claim, frozen, err := envelopeApply(t, txn)
		if err != nil {
			t.Fatal(err)
		}
		if got := remediation.MutationOutcome(f.ctx, frozen.state.input.Execution); got != tc.outcome {
			t.Fatalf("MutationOutcome %q, want %q", got, tc.outcome)
		}
		d := chooseDecision(f.ctx, frozen, remediation.StatusExecuting, "current")
		if d.RequestAfter != tc.outcome || d.Disposition != tc.disposition || d.QueueStatus != "failed" || d.ProjectCurrent {
			t.Fatalf("decision %+v, want request %q, disposition %q, queue failed, no projection", d, tc.outcome, tc.disposition)
		}
		if d.RequestAfter.RollbackEligible() {
			t.Fatalf("request %q offers a rollback", d.RequestAfter)
		}
		if _, e := f.pool.Exec(f.ctx, "INSERT INTO user_roles(user_id,role_id) SELECT requested_by,'security_admin' FROM remediation_requests WHERE id=$1", f.request); e != nil {
			t.Fatal(e)
		}
		if _, err = f.store.Finalize(f.ctx, claim, frozen); err != nil {
			t.Fatal(err)
		}
		var request, note, current, phase string
		var feeds int
		if e := f.pool.QueryRow(f.ctx, `SELECT r.status, COALESCE(r.review_note,''), s.current_status,
			(SELECT count(*) FROM notifications WHERE kind='remediation_failed' AND host_id=$2),
			(SELECT string_agg(phase_result,',') FROM remediation_transactions WHERE mutation_action_id=a.id)
			FROM remediation_requests r JOIN mutation_actions a ON a.request_id=r.id
			JOIN host_rule_state s ON s.host_id=$2 AND s.rule_id=a.rule_id
			WHERE r.id=$1`, f.request, f.host).Scan(&request, &note, &current, &feeds, &phase); e != nil {
			t.Fatal(e)
		}
		if request != string(tc.outcome) || phase != tc.phase || current != "fail" || feeds != 1 {
			t.Fatalf("stored request %q, phase %q, rule %q, %d notifications; want %q, %q, fail, 1", request, phase, current, feeds, tc.outcome, tc.phase)
		}
		if note != tc.note {
			t.Fatalf("review note %q, want %q", note, tc.note)
		}
	}
	t.Run("api-remediation/AC-25", func(t *testing.T) {
		t.Run("host_unchanged_false", func(t *testing.T) {
			check(t, row{false, remediation.StatusPartiallyApplied, "failed", "partially_applied", unconfirmedNote})
		})
		t.Run("host_unchanged_true", func(t *testing.T) {
			check(t, row{true, remediation.StatusFailed, "failed", "skipped", generalNote})
		})
	})
}
