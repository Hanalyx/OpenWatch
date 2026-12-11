package protectedmutation

import (
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/google/uuid"
)

// seedPreProtectionChange makes the fixture's request a change the earlier
// version applied: the request has the given status and its journal holds one
// committed step with a Kensa transaction ID and no mutation action.
func seedPreProtectionChange(t *testing.T, f *storeFixture, status string) string {
	t.Helper()
	txn := uuid.NewString()
	if _, e := f.pool.Exec(f.ctx, "UPDATE remediation_requests SET status=$2,review_note='approved by the change board' WHERE id=$1", f.request, status); e != nil {
		t.Fatal(e)
	}
	if _, e := f.pool.Exec(f.ctx, "INSERT INTO remediation_transactions(id,request_id,ordinal,rule_id,kensa_txn_id,phase_result) VALUES($1,$2,0,'mutation-fixture',$3,'committed')", uuid.New(), f.request, txn); e != nil {
		t.Fatal(e)
	}
	return txn
}

// @spec api-remediation
// @ac AC-38
// A rollback of a change applied before protected remediation is refused as
// permanently unavailable, before the catalog's retryable refusal, and records
// nothing. The request read reports the same fact as rollback_available.
func TestMutationRollbackUnavailableBeforeProtection(t *testing.T) {
	t.Run("api-remediation/AC-38", func(t *testing.T) {
		for _, status := range []string{"executed", "staged"} {
			for _, catalogOpen := range []bool{false, true} {
				f := newStoreFixture(t, catalogOpen)
				seedPreProtectionChange(t, f, status)
				_, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, Kind: mutationjob.Rollback, Actor: audit.SystemActor()})
				if !errors.Is(e, ErrRollbackUnavailable) {
					t.Fatalf("%s, catalog open %v: Enqueue = %v, want ErrRollbackUnavailable", status, catalogOpen, e)
				}
				if errors.Is(e, ErrCatalogUnavailable) || errors.Is(e, ErrDependencyUnavailable) {
					t.Fatalf("%s: the permanent refusal carried the retryable one: %v", status, e)
				}
				var actions, jobs int
				if e := f.pool.QueryRow(f.ctx, "SELECT (SELECT count(*) FROM mutation_actions),(SELECT count(*) FROM job_queue)").Scan(&actions, &jobs); e != nil || actions != 0 || jobs != 0 {
					t.Fatalf("%s: refusal recorded actions=%d jobs=%d (%v)", status, actions, jobs, e)
				}
				got, e := remediation.NewService(f.pool, nil).Get(f.ctx, f.request)
				if e != nil || got.RollbackAvailable {
					t.Fatalf("%s: Get rollback_available=%v (%v), want false", status, got.RollbackAvailable, e)
				}
			}
		}

		// A request that is not rollback-eligible is not refused by this
		// check: its rollback is the wrong state, not a missing record, and
		// its apply proceeds. Its read reports false.
		f := newStoreFixture(t, true)
		if got, e := remediation.NewService(f.pool, nil).Get(f.ctx, f.request); e != nil || got.RollbackAvailable {
			t.Fatalf("approved request rollback_available=%v (%v), want false", got.RollbackAvailable, e)
		}
		if _, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, Kind: mutationjob.Rollback, Actor: audit.SystemActor()}); e == nil || errors.Is(e, ErrRollbackUnavailable) {
			t.Fatalf("rollback of an approved request: %v, want a refusal other than ErrRollbackUnavailable", e)
		}
		if _, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, Kind: mutationjob.Apply, Actor: audit.SystemActor()}); e != nil {
			t.Fatalf("apply of an approved request: %v", e)
		}
	})
}
