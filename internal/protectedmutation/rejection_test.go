package protectedmutation

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-36
func TestMutationLegacyJobRefusesWithoutTrustingTarget(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		f := newStoreFixture(t, true)
		if _, e := queue.Enqueue(f.ctx, f.pool, "remediation", map[string]any{"version": 1, "host_id": uuid.NewString(), "request_id": f.request}); e != nil {
			t.Fatal(e)
		}
		j, ctx, e := queue.Dequeue(f.ctx, f.pool)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.store.VerifyJob(j); e == nil {
			t.Fatal("legacy job verified")
		}
		if e = f.store.RejectJob(ctx, j, ErrInvalid); e != nil {
			t.Fatal(e)
		}
		var queueStatus, status string
		var actions, submissions int
		e = f.pool.QueryRow(f.ctx, `SELECT q.status,r.status,(SELECT count(*) FROM mutation_actions),(SELECT count(*) FROM credprotect_submissions) FROM job_queue q CROSS JOIN remediation_requests r WHERE q.id=$1 AND r.id=$2`, j.ID, f.request).Scan(&queueStatus, &status, &actions, &submissions)
		if e != nil || queueStatus != "failed" || status != "approved" || actions != 0 || submissions != 0 {
			t.Fatal(queueStatus, status, actions, submissions, e)
		}
	})
}

// @spec api-remediation
// @ac AC-36
func TestMutationRejectedLinkedJobIsRecordOnly(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		f := newStoreFixture(t, true)
		action := f.enqueue(t)
		j, ctx, e := queue.Dequeue(f.ctx, f.pool)
		if e != nil {
			t.Fatal(e)
		}
		j.Payload = []byte(`{}`)
		if _, e = f.store.VerifyJob(j); e == nil {
			t.Fatal("invalid payload verified")
		}
		if e = f.store.RejectJob(ctx, j, ErrInvalid); e != nil {
			t.Fatal(e)
		}
		var verification, status, verdict string
		var entries int
		e = f.pool.QueryRow(f.ctx, `SELECT c.verification,q.status,r.decision,(SELECT count(*) FROM mutation_entries WHERE action_id=$1) FROM mutation_claims c JOIN mutation_receipts r ON r.claim_id=c.id JOIN job_queue q ON q.id=c.job_id WHERE c.action_id=$1`, action.ActionID).Scan(&verification, &status, &verdict, &entries)
		if e != nil || verification != "rejected" || status != "failed" || verdict != "not_started" || entries != 0 {
			t.Fatal(verification, status, verdict, entries, e)
		}
	})
}

// @spec api-remediation
// @ac AC-36
func TestMutationRejectedEnteredJobPreservesHold(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return nil, nil, errors.New("unknown entered fixture")
		}
		_, _ = c.Apply(f.ctx, op)
		j := &queue.Job{ID: claim.Lease().JobID, LeaseToken: claim.Lease().Token, JobType: "remediation", CorrelationID: claim.state.correlation, Payload: []byte(`{}`)}
		if e := f.store.RejectJob(f.ctx, j, ErrInvalid); e != nil {
			t.Fatal(e)
		}
		var status, verification string
		var held bool
		var receipts int
		e := f.pool.QueryRow(f.ctx, `SELECT q.status,c.verification,h.active_entry_id IS NOT NULL,(SELECT count(*) FROM mutation_receipts WHERE action_id=a.id) FROM mutation_actions a JOIN mutation_claims c ON c.action_id=a.id JOIN job_queue q ON q.id=a.job_id JOIN mutation_host_heads h ON h.host_record_id=a.host_record_id WHERE a.id=$1`, claim.state.payload.ActionID).Scan(&status, &verification, &held, &receipts)
		if e != nil || status != "processing" || verification != "verified" || !held || receipts != 0 {
			t.Fatal(status, verification, held, receipts, e)
		}
	})
}
