//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"testing"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-34
// A rollback uses only its own request's retained journal. Another request
// on the same host, executed and otherwise eligible, cannot name the first
// request's transaction as its target, explicitly or by implicit selection,
// whether it shares the rule or not; the refusal leaves no action, job or
// intent, and the original journal is unchanged.
func TestMutationRollbackRefusesAnotherRequestsTarget(t *testing.T) {
	t.Run("api-remediation/AC-34", func(t *testing.T) {
		for _, rule := range []string{"mutation-fixture", "other-fixture-rule"} {
			t.Run(rule, func(t *testing.T) {
				f, _, _, claim, _ := preparedRollback(t, false)
				target := claim.state.payload.TargetTxnID
				own, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, TargetTxnID: target, Kind: mutationjob.Rollback, Actor: audit.SystemActor()})
				if e != nil || !own.Existing {
					t.Fatal("control: the owning request's rollback was not its existing action", own, e)
				}
				other := uuid.New()
				if _, e = f.pool.Exec(f.ctx, "INSERT INTO remediation_requests(id,host_id,rule_id,status,requested_by) SELECT $1,host_id,$3,'executed',requested_by FROM remediation_requests WHERE id=$2", other, f.request, rule); e != nil {
					t.Fatal(e)
				}
				var journal []byte
				count := func() (actions, jobs, intents int) {
					t.Helper()
					if e := f.pool.QueryRow(f.ctx, "SELECT (SELECT count(*) FROM mutation_actions WHERE request_id=$1),(SELECT count(*) FROM job_queue WHERE job_type='remediation'),(SELECT count(*) FROM audit_events WHERE action='remediation.rolled_back' AND detail->>'outcome'='queued'),(SELECT COALESCE(jsonb_agg(to_jsonb(j) ORDER BY id),'[]')::text FROM remediation_transactions j WHERE request_id=$2)", other, f.request).Scan(&actions, &jobs, &intents, &journal); e != nil {
						t.Fatal(e)
					}
					return
				}
				_, jobsBefore, intentsBefore := count()
				journalBefore := string(journal)
				for _, explicit := range []uuid.UUID{target, uuid.Nil} {
					if got, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: other, TargetTxnID: explicit, Kind: mutationjob.Rollback, Actor: audit.SystemActor()}); e == nil {
						t.Fatalf("rollback of request %s accepted target %s from another request: %+v", other, explicit, got)
					}
					actions, jobs, intents := count()
					if actions != 0 || jobs != jobsBefore || intents != intentsBefore || string(journal) != journalBefore {
						t.Fatalf("refused rollback left effects: actions %d, jobs %d->%d, intents %d->%d, journal changed %t", actions, jobsBefore, jobs, intentsBefore, intents, string(journal) != journalBefore)
					}
				}
			})
		}
	})
}
