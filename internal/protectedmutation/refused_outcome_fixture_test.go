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
// @ac AC-19
// @ac AC-20
// @ac AC-21
// The OW-112 mappings hold on the protected terminal path that will carry
// native apply: the engine result goes through the native conversion,
// MutationOutcome and chooseDecision, and Finalize commits the decision.
func TestProtectedTerminalMapsRefusedAndHeldHost(t *testing.T) {
	route := "host web-07 holds unfinished transaction 0193a5c2-0000-7000-8000-000000000359: run `kensa recover --host web-07` to finish it before new work"
	refused := kensaapi.TransactionStatus(remediation.KensaStatusRefused)
	type row struct {
		txn           kensaapi.TransactionResult
		outcome       remediation.Status
		disposition   string
		phase         string
		queue         string
		notifications int
	}
	rows := map[string]row{
		"AC-19": {kensaapi.TransactionResult{Status: refused, HostUnchanged: true}, remediation.StatusNotApplied, "completed", "not_applied", "completed", 0},
		"AC-20": {kensaapi.TransactionResult{Status: refused, HostUnchanged: false}, remediation.StatusPartiallyApplied, "failed", "partially_applied", "failed", 1},
		"AC-21": {kensaapi.TransactionResult{Status: kensaapi.StatusErrored, HostUnchanged: true, Error: errors.New(route)}, remediation.StatusFailed, "failed", "skipped", "failed", 1},
	}
	check := func(t *testing.T, tc row) {
		t.Helper()
		tc.txn.TransactionID = uuid.New()
		f, claim, frozen, err := envelopeApply(t, tc.txn)
		if err != nil {
			t.Fatal(err)
		}
		if got := remediation.MutationOutcome(f.ctx, frozen.state.input.Execution); got != tc.outcome {
			t.Fatalf("MutationOutcome %q, want %q", got, tc.outcome)
		}
		d := chooseDecision(f.ctx, frozen, remediation.StatusExecuting, "current")
		if d.RequestAfter != tc.outcome || d.Disposition != tc.disposition || d.QueueStatus != tc.queue || d.ProjectCurrent {
			t.Fatalf("decision %+v, want request %q, disposition %q, queue %q, no projection", d, tc.outcome, tc.disposition, tc.queue)
		}
		if d.RequestAfter.RollbackEligible() || d.RequestAfter == remediation.StatusNotApplied && d.RequestAfter.HostMutated() {
			t.Fatalf("request %q offers a rollback or claims a host change", d.RequestAfter)
		}
		// One recipient who may execute remediation, as in the terminal
		// matrix, so a failure notification has someone to reach.
		if _, e := f.pool.Exec(f.ctx, "INSERT INTO user_roles(user_id,role_id) SELECT requested_by,'security_admin' FROM remediation_requests WHERE id=$1", f.request); e != nil {
			t.Fatal(e)
		}
		if _, err = f.store.Finalize(f.ctx, claim, frozen); err != nil {
			t.Fatal(err)
		}
		var request, queue, decision, current, phase string
		var feeds, rows int
		if e := f.pool.QueryRow(f.ctx, `SELECT r.status, q.status, rc.decision, s.current_status,
			(SELECT count(DISTINCT group_key) FROM notifications WHERE kind='remediation_failed' AND host_id=$2),
			(SELECT count(*) FROM notifications WHERE kind='remediation_failed' AND host_id=$2),
			(SELECT string_agg(phase_result,',') FROM remediation_transactions WHERE mutation_action_id=a.id)
			FROM remediation_requests r JOIN mutation_actions a ON a.request_id=r.id JOIN job_queue q ON q.id=a.job_id
			JOIN mutation_receipts rc ON rc.action_id=a.id JOIN host_rule_state s ON s.host_id=$2 AND s.rule_id=a.rule_id
			WHERE r.id=$1`, f.request, f.host).Scan(&request, &queue, &decision, &current, &feeds, &rows, &phase); e != nil {
			t.Fatal(e)
		}
		if request != string(tc.outcome) || queue != tc.queue || decision != tc.disposition {
			t.Fatalf("stored request %q, queue %q, receipt %q; want %q, %q, %q", request, queue, decision, tc.outcome, tc.queue, tc.disposition)
		}
		if phase != tc.phase {
			t.Fatalf("journal phase_result %q, want %q", phase, tc.phase)
		}
		if current != "fail" {
			t.Fatalf("rule state %q: a non-executed terminal flipped the rule", current)
		}
		if feeds != tc.notifications || rows != tc.notifications {
			t.Fatalf("%d failure notifications (%d rows), want %d", feeds, rows, tc.notifications)
		}
	}
	t.Run("api-remediation/AC-19", func(t *testing.T) { check(t, rows["AC-19"]) })
	t.Run("api-remediation/AC-20", func(t *testing.T) { check(t, rows["AC-20"]) })
	t.Run("api-remediation/AC-21", func(t *testing.T) { check(t, rows["AC-21"]) })
}
