package protectedmutation

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-28
func TestMutationStaleTerminalReplay(t *testing.T) {
	t.Run("api-remediation/AC-28", func(t *testing.T) {
		for _, edit := range []string{"account", "endpoint", "aba"} {
			t.Run(edit, func(t *testing.T) {
				f := newStoreFixture(t, true)
				c, op, claim := fixtureOperation(t, f)
				sentinel := errors.New("engine stopped after progress")
				txn := uuid.New()
				c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
					return &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{{TxnID: txn, Status: "partially_applied", Evidence: []byte(`{"progress":true}`)}}}, nil, sentinel
				}
				if _, e := c.Apply(f.ctx, op); !errors.Is(e, sentinel) {
					t.Fatal(e)
				}
				out, e := op.Finish(nil)
				if !errors.Is(e, sentinel) {
					t.Fatal(e)
				}
				frozen, e := f.store.FreezeTerminal(claim, out)
				if e != nil {
					t.Fatal(e)
				}
				query := "UPDATE credentials SET username='changed' WHERE name='mutation-fixture'"
				if edit == "endpoint" {
					query = "UPDATE hosts SET port=23 WHERE id=$1"
				}
				if edit == "aba" {
					query = "UPDATE credentials SET username='changed' WHERE name='mutation-fixture'"
				}
				var args []any
				if edit == "endpoint" {
					args = []any{f.host}
				}
				if _, e = f.pool.Exec(f.ctx, query, args...); e != nil {
					t.Fatal(e)
				}
				if edit == "aba" {
					if _, e = f.pool.Exec(f.ctx, "UPDATE credentials SET username='ops' WHERE name='mutation-fixture'"); e != nil {
						t.Fatal(e)
					}
				}
				result, e := f.store.Finalize(f.ctx, claim, frozen)
				if e != nil {
					t.Fatal(e)
				}
				reason := "account_changed"
				if edit == "endpoint" {
					reason = "endpoint_changed"
				}
				var auditOutcome string
				if e = f.pool.QueryRow(f.ctx, "SELECT outcome FROM audit_events WHERE id=$1", uuid.NewSHA1(claim.state.payload.ActionID, []byte("terminal-audit"))).Scan(&auditOutcome); e != nil || auditOutcome != "failure" {
					t.Fatal("stale audit is not a failure", auditOutcome, e)
				}
				d := result.Receipt.state.decision
				if d.Disposition != "stale_origin" || d.OriginDisposition != reason || d.RequestAfter != "partially_applied" || d.ProjectCurrent || d.ClearHold {
					t.Fatalf("bad stale decision %+v", d)
				}
				var status, phase string
				var hold *uuid.UUID
				if e = f.pool.QueryRow(f.ctx, "SELECT r.status,h.active_entry_id,t.phase_result FROM remediation_requests r JOIN mutation_host_heads h ON h.host_record_id=r.host_id JOIN remediation_transactions t ON t.request_id=r.id WHERE r.id=$1", f.request).Scan(&status, &hold, &phase); e != nil {
					t.Fatal(e)
				}
				if status != "partially_applied" || phase != "partially_applied" || hold == nil {
					t.Fatal(status, hold, phase)
				}
				// A subsequent account change cannot rewrite the committed origin verdict or effects.
				if _, e = f.pool.Exec(f.ctx, "UPDATE credentials SET username='later' WHERE name='mutation-fixture'"); e != nil {
					t.Fatal(e)
				}
				replay, e := f.store.Finalize(f.ctx, claim, frozen)
				if e != nil || !replay.Replayed {
					t.Fatal(replay, e)
				}
				if replay.Receipt.state.digest != result.Receipt.state.digest {
					t.Fatal("receipt recomputed")
				}
				var count int
				if e = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM remediation_transactions WHERE mutation_action_id=$1", claim.state.payload.ActionID).Scan(&count); e != nil || count != 1 {
					t.Fatal(count, e)
				}
			})
		}
	})
}

// @spec api-remediation
// @ac AC-28
func TestMutationTerminalAtomicFailure(t *testing.T) {
	t.Run("api-remediation/AC-28", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{{TxnID: uuid.New(), Status: "partially_applied", Evidence: []byte(`{}`)}}}, nil, errors.New("fixture failure")
		}
		_, _ = c.Apply(f.ctx, op)
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.pool.Exec(f.ctx, `CREATE FUNCTION fixture_terminal_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected receipt writer failure'; END $$; CREATE TRIGGER fixture_terminal_failure BEFORE INSERT ON mutation_receipts FOR EACH ROW EXECUTE FUNCTION fixture_terminal_failure()`)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.store.Finalize(f.ctx, claim, frozen); e == nil {
			t.Fatal("failure ignored")
		}
		var journals, receipts int
		var status, queueStatus string
		e = f.pool.QueryRow(f.ctx, `SELECT (SELECT count(*) FROM remediation_transactions WHERE mutation_action_id=$1),(SELECT count(*) FROM mutation_receipts WHERE action_id=$1),r.status,q.status FROM mutation_actions a JOIN remediation_requests r ON r.id=a.request_id JOIN job_queue q ON q.id=a.job_id WHERE a.id=$1`, claim.state.payload.ActionID).Scan(&journals, &receipts, &status, &queueStatus)
		if e != nil {
			t.Fatal(e)
		}
		if journals != 0 || receipts != 0 || status != "executing" || queueStatus != "processing" {
			t.Fatal(journals, receipts, status, queueStatus)
		}
		if _, e = f.pool.Exec(f.ctx, "DROP TRIGGER fixture_terminal_failure ON mutation_receipts"); e != nil {
			t.Fatal(e)
		}
		if _, e = f.store.Finalize(f.ctx, claim, frozen); e != nil {
			t.Fatal(e)
		}
	})
}
