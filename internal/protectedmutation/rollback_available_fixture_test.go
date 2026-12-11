//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-38
// A protected journal row is a rollback target only for its own request's
// rule and only when it committed or staged. Rows a protected action recorded
// for another rule or in another phase, on the same request or on another
// request of the same host, are never a rollback target: they cannot be named
// explicitly, implicit selection passes them over, and they do not make
// rollback_available true. A protected request that has been rolled back
// reports rollback_available false.
func TestMutationRollbackTargetIsOwnRuleAndPhase(t *testing.T) {
	t.Run("api-remediation/AC-38", func(t *testing.T) {
		f, _, txn := appliedRollbackTarget(t, documentVersion, false)
		svc := remediation.NewService(f.pool, nil)
		var action uuid.UUID
		if e := f.pool.QueryRow(f.ctx, "SELECT mutation_action_id FROM remediation_transactions WHERE request_id=$1 AND kensa_txn_id=$2", f.request, txn.String()).Scan(&action); e != nil {
			t.Fatal(e)
		}
		// Rows the protected writer would not record for this request, each
		// with a protected action, so only the rule and phase conditions can
		// exclude them.
		row := func(request uuid.UUID, ordinal int, rule, phase string) uuid.UUID {
			t.Helper()
			id := uuid.New()
			if _, e := f.pool.Exec(f.ctx, "INSERT INTO remediation_transactions(id,request_id,ordinal,rule_id,kensa_txn_id,phase_result,mutation_action_id) VALUES($1,$2,$3,$4,$5,$6,$7)", uuid.New(), request, ordinal, rule, id.String(), phase, action); e != nil {
				t.Fatal(e)
			}
			return id
		}
		otherRule := row(f.request, 100, "other-fixture-rule", "committed")
		otherPhase := row(f.request, 101, "mutation-fixture", "rolled_back")
		rollbacks := func() (n int) {
			if e := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mutation_actions WHERE request_id=$1 AND kind='rollback'", f.request).Scan(&n); e != nil {
				t.Fatal(e)
			}
			return n
		}
		for name, target := range map[string]uuid.UUID{"other rule": otherRule, "other phase": otherPhase} {
			if got, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, TargetTxnID: target, Kind: mutationjob.Rollback, Actor: audit.SystemActor()}); e == nil {
				t.Fatalf("explicit %s target accepted: %+v", name, got)
			}
			if n := rollbacks(); n != 0 {
				t.Fatalf("refused %s target recorded %d rollback actions", name, n)
			}
		}
		if _, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, Kind: mutationjob.Rollback, Actor: audit.SystemActor()}); e != nil {
			t.Fatalf("implicit rollback: %v", e)
		}
		var chosen uuid.UUID
		if e := f.pool.QueryRow(f.ctx, "SELECT target_txn_id FROM mutation_actions WHERE request_id=$1 AND kind='rollback'", f.request).Scan(&chosen); e != nil || chosen != txn {
			t.Fatalf("implicit rollback chose %s (%v), want the committed step %s", chosen, e, txn)
		}
		if got, e := svc.Get(f.ctx, f.request); e != nil || !got.RollbackAvailable {
			t.Fatalf("control: the applied request rollback_available=%v (%v)", got.RollbackAvailable, e)
		}

		// Another executed request on the host whose only protected rows are
		// another rule's and another phase's.
		other := uuid.New()
		if _, e := f.pool.Exec(f.ctx, "INSERT INTO remediation_requests(id,host_id,rule_id,status,requested_by) SELECT $1,host_id,'second-fixture-rule','executed',requested_by FROM remediation_requests WHERE id=$2", other, f.request); e != nil {
			t.Fatal(e)
		}
		row(other, 102, "mutation-fixture", "committed")
		row(other, 103, "second-fixture-rule", "rolled_back")
		if got, e := svc.Get(f.ctx, other); e != nil || got.RollbackAvailable {
			t.Fatalf("request with only another rule's and another phase's rows: rollback_available=%v (%v)", got.RollbackAvailable, e)
		}
		if _, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: other, Kind: mutationjob.Rollback, Actor: audit.SystemActor()}); !errors.Is(e, ErrRollbackUnavailable) {
			t.Fatalf("rollback of that request: %v, want ErrRollbackUnavailable", e)
		}
	})
}

// @spec api-remediation
// @ac AC-38
// rollback_available is true while a protected change is executed and false
// once a protected rollback restored it, though its committed journal row is
// retained.
func TestMutationRolledBackRequestHasNoRollback(t *testing.T) {
	t.Run("api-remediation/AC-38", func(t *testing.T) {
		f, c, op, claim, _ := preparedRollback(t, true)
		svc := remediation.NewService(f.pool, nil)
		if got, e := svc.Get(f.ctx, f.request); e != nil || got.Status != remediation.StatusExecuted || !got.RollbackAvailable {
			t.Fatalf("before rollback: status=%s rollback_available=%v (%v)", got.Status, got.RollbackAvailable, e)
		}
		c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			factory, e := newMutationFactory(o)
			if e != nil {
				return nil, nil, e
			}
			transport, e := factory.Connect(ctx, o.hostConfig())
			if e != nil {
				return nil, nil, e
			}
			defer transport.Close()
			if _, e = transport.Run(ctx, "cat /etc/os-release"); e != nil {
				return nil, nil, e
			}
			return nil, &mutationresult.RollbackResult{Status: "rolled_back", Evidence: []byte(`{"restored":true}`)}, nil
		}
		if _, e := c.Rollback(f.ctx, op); e != nil {
			t.Fatal(e)
		}
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.store.Finalize(f.ctx, claim, frozen); e != nil {
			t.Fatal(e)
		}
		var retained int
		if e = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM remediation_transactions WHERE request_id=$1 AND phase_result='committed' AND mutation_action_id IS NOT NULL", f.request).Scan(&retained); e != nil || retained == 0 {
			t.Fatalf("the committed protected row was not retained: %d (%v)", retained, e)
		}
		got, e := svc.Get(f.ctx, f.request)
		if e != nil || got.Status != remediation.StatusRolledBack || got.RollbackAvailable {
			t.Fatalf("after rollback: status=%s rollback_available=%v (%v)", got.Status, got.RollbackAvailable, e)
		}
	})
}
