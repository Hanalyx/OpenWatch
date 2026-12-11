//go:build openwatch_adapter_fixture

package worker

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/google/uuid"
)

// refusalCase is one startup refusal: a stable code and its fixed message.
type refusalCase struct{ code, message string }

// The C-05 cases of system-kensa-evidence-key AC-06 on the protected path. The
// corpus case of the legacy path becomes engine_unavailable: the protected
// apply takes its rule from the reviewed variant and never reads the corpus.
var applyRefusals = []refusalCase{
	{mutationresult.RefusalEvidenceKeyMissing, "the Kensa evidence signing key /etc/openwatch/keys/kensa-evidence.key does not exist"},
	{mutationresult.RefusalEvidenceKeyNotConfigured, "no Kensa evidence signing key is configured"},
	{mutationresult.RefusalEvidencePublicKeyMissing, "the public key for the Kensa evidence signing key /etc/openwatch/keys/kensa-evidence.key (key ID ab12) is not in /etc/openwatch/keys/kensa-evidence-public"},
	{mutationresult.RefusalEvidenceKeyUnreadable, "the Kensa evidence signing key /etc/openwatch/keys/kensa-evidence.key cannot be read"},
	{mutationresult.RefusalEngineUnavailable, mutationresult.RefusalEngineUnavailableMessage},
}

func refusedSigning(c refusalCase) protectedmutation.Signing {
	return protectedmutation.Signing{Refused: &mutationresult.Refusal{Code: c.code, Message: c.message}}
}

// terminalAudit returns the one terminal audit event of code for the request.
func terminalAudit(t *testing.T, f *mutationOwnedFixture, code string) (outcome string, detail map[string]any) {
	t.Helper()
	rows, e := f.network.Pool.Query(f.ctx, "SELECT outcome,detail FROM audit_events WHERE action=$1 AND resource_id=$2", code, f.request.String())
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		var raw []byte
		if e = rows.Scan(&outcome, &raw); e != nil {
			t.Fatal(e)
		}
		n++
		if e = json.Unmarshal(raw, &detail); e != nil {
			t.Fatal(e)
		}
	}
	if n != 1 {
		t.Fatalf("%d %s audit events for the request, want 1", n, code)
	}
	return outcome, detail
}

func receiptDecision(t *testing.T, f *mutationOwnedFixture, action uuid.UUID) map[string]any {
	t.Helper()
	var raw []byte
	if e := f.network.Pool.QueryRow(f.ctx, "SELECT decision_bytes FROM mutation_receipts WHERE action_id=$1", action).Scan(&raw); e != nil {
		t.Fatal(e)
	}
	i := strings.IndexByte(string(raw), 0)
	var doc map[string]any
	if e := json.Unmarshal(raw[i+1:], &doc); e != nil {
		t.Fatal(e)
	}
	return doc
}

// @spec system-kensa-evidence-key
// @ac AC-06
// C-05 on the protected path: a refused apply fails the request with the
// stable reason, before any host contact, and completes the job.
func TestProtectedApplyRefusedFailsBeforeHost(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		for _, c := range applyRefusals {
			t.Run(c.code, func(t *testing.T) {
				f := newMutationOwnedFixture(t, protectedmutation.AdapterFixtureMutationComplete, func(d *protectedmutation.MutationDependencies) {
					d.Signing = refusedSigning(c)
				})
				runOwnedFixtureOnce(t, f)
				pool := f.network.Pool
				var status, note, job, lastError string
				var journal, feed int
				if e := pool.QueryRow(f.ctx, `SELECT r.status,COALESCE(r.review_note,''),q.status,COALESCE(q.last_error,''),
					(SELECT count(*) FROM remediation_transactions WHERE request_id=r.id),
					(SELECT count(*) FROM notifications WHERE kind='remediation_failed')
					FROM remediation_requests r JOIN mutation_actions a ON a.request_id=r.id JOIN job_queue q ON q.id=a.job_id WHERE r.id=$1`, f.request).Scan(&status, &note, &job, &lastError, &journal, &feed); e != nil {
					t.Fatal(e)
				}
				if f.network.Execs.Load() != 0 || f.network.Authentications.Load() != 0 {
					t.Fatalf("refused apply contacted the host: %d commands, %d authentications", f.network.Execs.Load(), f.network.Authentications.Load())
				}
				want := "Remediation did not start: " + c.message + ". No host change was made."
				if status != "failed" || note != want || journal != 0 || job != "completed" || feed < 1 {
					t.Fatalf("status=%s note=%q journal=%d job=%s last_error=%q feed=%d; want failed, %q, 0 journal rows, job completed, a failure alert", status, note, journal, job, lastError, feed, want)
				}
				for _, leak := range []string{"permission denied", "lstat", "open ", "kensa:"} {
					if strings.Contains(note, leak) {
						t.Fatalf("review note carries raw error text %q", leak)
					}
				}
				outcome, detail := terminalAudit(t, f, "remediation.executed")
				if outcome != string(audit.OutcomeFailure) || detail["reason_code"] != c.code || detail["reason"] != "unavailable" {
					t.Fatalf("audit outcome=%s detail=%v; want failure with reason unavailable and reason_code %s", outcome, detail, c.code)
				}
				if d := receiptDecision(t, f, f.enqueued.ActionID); d["code"] != c.code || d["reason"] != "unavailable" || d["disposition"] != "not_started" {
					t.Fatalf("terminal decision %v does not carry code %s", d, c.code)
				}
			})
		}
	})
}

// @spec system-kensa-evidence-key
// @ac AC-07
// C-06 on the protected path: a refused rollback leaves the applied request,
// its note, its journal and its handle as they were, and fails the job with
// "rollback did not start". The same handle can be rolled back again.
func TestProtectedRollbackRefusedPreservesApply(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-07", func(t *testing.T) {
		f := newMutationOwnedFixture(t, protectedmutation.AdapterFixtureMutationComplete)
		runOwnedFixtureOnce(t, f)
		pool := f.network.Pool
		var status, note, txn string
		var journal int
		read := func() {
			t.Helper()
			if e := pool.QueryRow(f.ctx, `SELECT r.status,COALESCE(r.review_note,''),(SELECT count(*) FROM remediation_transactions WHERE request_id=r.id),
				(SELECT kensa_txn_id FROM remediation_transactions WHERE request_id=r.id ORDER BY ordinal LIMIT 1) FROM remediation_requests r WHERE r.id=$1`, f.request).Scan(&status, &note, &journal, &txn); e != nil {
				t.Fatal(e)
			}
		}
		read()
		if status != "executed" || journal != 1 {
			t.Fatalf("seed apply: status=%s journal=%d", status, journal)
		}
		beforeNote, handle := note, uuid.MustParse(txn)
		execsBefore := f.network.Execs.Load()

		c := refusalCase{mutationresult.RefusalEvidenceKeyMissing, "the Kensa evidence signing key /etc/openwatch/keys/kensa-evidence.key does not exist"}
		refused := f.workerWith(t, refusedSigning(c))
		rb, e := f.store.Enqueue(f.ctx, protectedmutation.EnqueueRequest{RequestID: f.request, TargetTxnID: handle, Kind: mutationjob.Rollback, Actor: audit.SystemActor()})
		if e != nil {
			t.Fatal(e)
		}
		f.processor = refused
		runOwnedFixtureOnce(t, f)

		read()
		if f.network.Execs.Load() != execsBefore {
			t.Fatal("refused rollback contacted the host")
		}
		if status != "executed" || note != beforeNote || journal != 1 || txn != handle.String() {
			t.Fatalf("refused rollback changed the apply record: status=%s note=%q journal=%d handle=%s", status, note, journal, txn)
		}
		var job, lastError string
		if e = pool.QueryRow(f.ctx, "SELECT status,COALESCE(last_error,'') FROM job_queue WHERE id=$1", rb.JobID).Scan(&job, &lastError); e != nil {
			t.Fatal(e)
		}
		if job != "failed" || lastError != "rollback did not start: "+c.message {
			t.Fatalf("rollback job status=%s last_error=%q; want failed with %q", job, lastError, "rollback did not start: "+c.message)
		}
		outcome, detail := terminalAudit(t, f, "remediation.rolled_back")
		if outcome != string(audit.OutcomeFailure) || detail["outcome"] != "not_started" || detail["reason_code"] != c.code {
			t.Fatalf("rollback audit outcome=%s detail=%v; want not_started with reason_code %s", outcome, detail, c.code)
		}
		if d := receiptDecision(t, f, rb.ActionID); d["code"] != c.code {
			t.Fatalf("terminal decision %v does not carry code %s", d, c.code)
		}
		again, e := f.store.Enqueue(f.ctx, protectedmutation.EnqueueRequest{RequestID: f.request, TargetTxnID: handle, Kind: mutationjob.Rollback, Actor: audit.SystemActor()})
		if e != nil || again.ActionID == rb.ActionID {
			t.Fatalf("the handle could not be rolled back again after the refusal: %v", e)
		}
	})
}
