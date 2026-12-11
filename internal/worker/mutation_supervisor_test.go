package worker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/queue"
)

// @spec system-worker-subcommand
// @ac AC-24
func TestMutationScopeSharesOriginalDrain(t *testing.T) {
	t.Run("system-worker-subcommand/AC-24", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		ctx := correlation.Set(context.Background(), "mutation-drain-fixture")
		supervisor, e := NewReadSupervisor(ctx, 50*time.Millisecond)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = queue.Enqueue(ctx, pool, RemediationJobType, map[string]any{"invalid_before_auth": true}); e != nil {
			t.Fatal(e)
		}
		job, jobCtx, e := queue.Dequeue(ctx, pool)
		if e != nil {
			t.Fatal(e)
		}
		scope, e := supervisor.ClaimMutation(jobCtx, job, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		if scope.Budget() != nil || scope.MutationBudget() == nil {
			t.Fatal("mutation used a read budget")
		}
		if value, _ := correlation.From(scope.MutationBudget().WorkContext()); value != job.CorrelationID {
			t.Fatal("job correlation replaced", value)
		}
		supervisor.StopClaims()
		select {
		case <-scope.MutationBudget().WorkContext().Done():
		case <-time.After(time.Second):
			t.Fatal("drain did not cancel detached mutation scope")
		}
		if !errors.Is(scope.MutationBudget().WorkContext().Err(), context.Canceled) {
			t.Fatal("wrong stop identity")
		}
		if e = scope.MutationBudget().Record(func(record context.Context) error {
			if record.Err() != nil {
				t.Fatal("shutdown discarded final recording")
			}
			return nil
		}); e != nil {
			t.Fatal(e)
		}
		scope.Done()
		scope.Done()
		supervisor.Join()
	})
}

// @spec system-worker-subcommand
// @ac AC-24
func TestMutationLateClaimIsRecordOnly(t *testing.T) {
	t.Run("system-worker-subcommand/AC-24", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		ctx := correlation.Set(context.Background(), "late-mutation-fixture")
		supervisor, e := NewReadSupervisor(ctx, 50*time.Millisecond)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = queue.Enqueue(ctx, pool, RemediationJobType, map[string]any{}); e != nil {
			t.Fatal(e)
		}
		job, jobCtx, e := queue.Dequeue(ctx, pool)
		if e != nil {
			t.Fatal(e)
		}
		supervisor.StopClaims()
		scope, e := supervisor.ClaimMutation(jobCtx, job, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		if scope.MutationBudget().WorkContext().Err() == nil {
			t.Fatal("late claim obtained fresh work authority")
		}
		if e = scope.MutationBudget().Record(func(record context.Context) error { return record.Err() }); e != nil {
			t.Fatal(e)
		}
		scope.Done()
		supervisor.Join()
	})
}
