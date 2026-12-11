package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// legacyJobNote is the fixed note a request gets when its job was queued by
// the earlier version and the upgraded worker refused it.
const legacyJobNote = "Remediation did not start: it was queued before this server was upgraded, and the upgraded server does not run jobs queued by the earlier version; request the fix again to run it. No host change was made."

// protectedLegacyWorker is a protected worker on a fresh database, with no
// legacy execution function.
func protectedLegacyWorker(t *testing.T) (*RemediationWorker, *pgxpool.Pool, []byte, context.Context) {
	t.Helper()
	pool := dbtest.FreshPool(t)
	ctx := correlation.Set(context.Background(), "protected-legacy-job")
	if e := secretkey.SetEphemeral(); e != nil {
		t.Fatal(e)
	}
	key, e := secretkey.Active()
	if e != nil {
		t.Fatal(e)
	}
	process, e := credprotect.StartProcess(ctx, pool, key)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(process.Close)
	binding, _, e := protectedmutation.ProductionCatalog()
	if e != nil {
		t.Fatal(e)
	}
	queueKey := remediationKey(t)
	svc := remediation.NewService(pool, nil)
	writer := transactionlog.NewWriter(pool, nil)
	store, e := protectedmutation.New(protectedmutation.Dependencies{Pool: pool, QueueKey: queueKey, Observations: process.Observations(), Journal: svc, Current: writer, Feed: notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(pool)), Catalog: binding})
	if e != nil {
		t.Fatal(e)
	}
	coordinator, e := protectedmutation.NewCoordinator(ctx, protectedmutation.MutationDependencies{Store: store, Process: process, KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: mutationWorkerPolicy{}, NativeStorePath: filepath.Join(t.TempDir(), "native.sqlite")})
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = coordinator.Close() })
	cfg := RemediationConfig{Pool: pool, Executor: kensa.NewExecutor(nil, nil).WithMutationCoordinator(coordinator), Service: svc, Writer: writer, QueueKey: queueKey}
	worker, e := NewProtectedRemediationWorker(cfg, coordinator, store)
	if e != nil {
		t.Fatal(e)
	}
	return worker, pool, queueKey, ctx
}

// processLegacyOne dequeues the one pending job and runs it through the protected
// worker, returning the job and the WARN records the worker logged about it.
func processLegacyOne(t *testing.T, worker *RemediationWorker, pool *pgxpool.Pool, ctx context.Context) (*queue.Job, []map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
	defer slog.SetDefault(prev)
	job, jobCtx, e := queue.Dequeue(ctx, pool)
	if e != nil {
		t.Fatal(e)
	}
	supervisor, e := NewReadSupervisor(ctx, time.Second)
	if e != nil {
		t.Fatal(e)
	}
	scope, e := supervisor.ClaimMutation(jobCtx, job, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	worker.ProcessMutation(scope, job)
	supervisor.Join()
	var warns []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var r map[string]any
		if json.Unmarshal([]byte(line), &r) == nil && r["level"] == "WARN" && r["job_id"] == job.ID.String() {
			warns = append(warns, r)
		}
	}
	return job, warns
}

// @spec api-remediation
// @ac AC-36
// A remediation job the earlier version queued, left on the queue across the
// upgrade, is never run. It is not lost silently either: the worker logs one
// WARN naming the job, the request and the reason, and a queued execute moves
// its approved request to failed with a fixed note saying it did not start
// and no host change was made. A rollback leaves its request's status as it
// was, and an execute naming another host leaves its request as it was. A v1 job whose signature does not verify
// changes no request.
func TestProtectedWorkerReportsLegacyJob(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		worker, pool, queueKey, ctx := protectedLegacyWorker(t)
		user := seedUser(t, pool)
		host := seedHost(t, pool, user)
		request := func(status, note string) uuid.UUID {
			id := uuid.New()
			if _, e := pool.Exec(ctx, "INSERT INTO remediation_requests(id,host_id,rule_id,status,requested_by,review_note) VALUES($1,$2,$3,$4,$5,$6)", id, host, "rule-"+id.String(), status, user, note); e != nil {
				t.Fatal(e)
			}
			return id
		}
		read := func(id uuid.UUID) (status, note string) {
			if e := pool.QueryRow(ctx, "SELECT status,COALESCE(review_note,'') FROM remediation_requests WHERE id=$1", id).Scan(&status, &note); e != nil {
				t.Fatal(e)
			}
			return status, note
		}
		job := func(j *queue.Job) (status, lastError string) {
			if e := pool.QueryRow(ctx, "SELECT status,COALESCE(last_error,'') FROM job_queue WHERE id=$1", j.ID).Scan(&status, &lastError); e != nil {
				t.Fatal(e)
			}
			return status, lastError
		}

		approved := request("approved", "auto-approved")
		body := MarshalRemediationJob(queueKey, RemediationPayload{RequestID: approved, HostID: host, RuleID: "rule-" + approved.String(), Action: RemediationActionExecute})
		if _, e := queue.Enqueue(ctx, pool, RemediationJobType, body); e != nil {
			t.Fatal(e)
		}
		j, warns := processLegacyOne(t, worker, pool, ctx)
		if s, le := job(j); s != "failed" || le != "legacy_untracked" {
			t.Fatalf("execute job status=%s last_error=%q", s, le)
		}
		if s, n := read(approved); s != "failed" || n != legacyJobNote {
			t.Fatalf("request status=%s note=%q; want failed with %q", s, n, legacyJobNote)
		}
		if len(warns) != 1 || warns[0]["request_id"] != approved.String() || warns[0]["reason"] != "legacy_untracked" || warns[0]["request_status"] != "failed" {
			t.Fatalf("warnings for the execute job: %v", warns)
		}

		executed := request("executed", "Fix applied and validated on the host.")
		body = MarshalRemediationJob(queueKey, RemediationPayload{RequestID: executed, HostID: host, RuleID: "rule-" + executed.String(), Action: RemediationActionRollback, TxnID: uuid.New()})
		if _, e := queue.Enqueue(ctx, pool, RemediationJobType, body); e != nil {
			t.Fatal(e)
		}
		j, warns = processLegacyOne(t, worker, pool, ctx)
		if s, le := job(j); s != "failed" || le != "legacy_untracked" {
			t.Fatalf("rollback job status=%s last_error=%q", s, le)
		}
		// The note it gains is AC-38's; the approver's note stays first.
		if s, n := read(executed); s != "executed" || !strings.HasPrefix(n, "Fix applied and validated on the host.\n") {
			t.Fatalf("a legacy rollback changed its request: status=%s note=%q", s, n)
		}
		if len(warns) != 1 || warns[0]["request_id"] != executed.String() || warns[0]["request_status"] != "executed" {
			t.Fatalf("warnings for the rollback job: %v", warns)
		}

		pending := request("approved", "auto-approved")
		body = MarshalRemediationJob(queueKey, RemediationPayload{RequestID: pending, HostID: host, RuleID: "rule-" + pending.String(), Action: RemediationActionRollback, TxnID: uuid.New()})
		if _, e := queue.Enqueue(ctx, pool, RemediationJobType, body); e != nil {
			t.Fatal(e)
		}
		_, warns = processLegacyOne(t, worker, pool, ctx)
		if s, _ := read(pending); s != "approved" || len(warns) != 1 {
			t.Fatalf("a legacy rollback naming an approved request: status=%s warnings=%v", s, warns)
		}

		moved := request("approved", "auto-approved")
		body = MarshalRemediationJob(queueKey, RemediationPayload{RequestID: moved, HostID: uuid.New(), RuleID: "rule-" + moved.String(), Action: RemediationActionExecute})
		if _, e := queue.Enqueue(ctx, pool, RemediationJobType, body); e != nil {
			t.Fatal(e)
		}
		j, warns = processLegacyOne(t, worker, pool, ctx)
		if s, le := job(j); s != "failed" || le != "legacy_untracked" {
			t.Fatalf("a legacy job naming another host: job status=%s last_error=%q, want failed legacy_untracked", s, le)
		}
		if s, _ := read(moved); s != "approved" {
			t.Fatalf("a legacy job naming another host changed its request to %s", s)
		}
		if len(warns) != 1 || warns[0]["request_id"] != moved.String() || warns[0]["request_status"] != "approved" {
			t.Fatalf("warnings for the job naming another host: %v", warns)
		}

		forged := request("approved", "auto-approved")
		other := make([]byte, len(queueKey))
		copy(other, queueKey)
		other[0] ^= 0xff
		body = MarshalRemediationJob(other, RemediationPayload{RequestID: forged, HostID: host, RuleID: "rule-" + forged.String(), Action: RemediationActionExecute})
		if _, e := queue.Enqueue(ctx, pool, RemediationJobType, body); e != nil {
			t.Fatal(e)
		}
		j, warns = processLegacyOne(t, worker, pool, ctx)
		if s, _ := job(j); s != "failed" {
			t.Fatalf("forged job status=%s", s)
		}
		if s, _ := read(forged); s != "approved" {
			t.Fatalf("a job whose signature does not verify changed its request to %s", s)
		}
		for _, w := range warns {
			if w["request_id"] != nil {
				t.Fatalf("a forged job's request was named as trusted: %v", w)
			}
		}
	})
}

// @spec api-remediation
// @ac AC-38
// A rollback the earlier version queued for a change it applied is dropped,
// and its request says so: the status stays executed, and the review note
// gains, after the approver's note, a fixed note that the rollback did not
// run, that OpenWatch cannot roll the change back, the Kensa transaction ID,
// and where the manual recovery is documented. It names no command. A second
// such job adds nothing, and a job naming another host changes nothing.
func TestProtectedWorkerNotesDroppedLegacyRollback(t *testing.T) {
	t.Run("api-remediation/AC-38", func(t *testing.T) {
		worker, pool, queueKey, ctx := protectedLegacyWorker(t)
		user := seedUser(t, pool)
		host := seedHost(t, pool, user)
		change := func(note string) (uuid.UUID, string) {
			id, txn := uuid.New(), uuid.NewString()
			if _, e := pool.Exec(ctx, "INSERT INTO remediation_requests(id,host_id,rule_id,status,requested_by,review_note) VALUES($1,$2,$3,'executed',$4,NULLIF($5,''))", id, host, "rule-"+id.String(), user, note); e != nil {
				t.Fatal(e)
			}
			if _, e := pool.Exec(ctx, "INSERT INTO remediation_transactions(id,request_id,ordinal,rule_id,kensa_txn_id,phase_result) VALUES($1,$2,0,$3,$4,'committed')", uuid.New(), id, "rule-"+id.String(), txn); e != nil {
				t.Fatal(e)
			}
			return id, txn
		}
		rollback := func(request, onHost uuid.UUID) {
			t.Helper()
			body := MarshalRemediationJob(queueKey, RemediationPayload{RequestID: request, HostID: onHost, RuleID: "rule-" + request.String(), Action: RemediationActionRollback, TxnID: uuid.New()})
			if _, e := queue.Enqueue(ctx, pool, RemediationJobType, body); e != nil {
				t.Fatal(e)
			}
			if _, warns := processLegacyOne(t, worker, pool, ctx); len(warns) != 1 {
				t.Fatalf("warnings for a legacy rollback: %v", warns)
			}
		}
		read := func(id uuid.UUID) (status, note string) {
			if e := pool.QueryRow(ctx, "SELECT status,COALESCE(review_note,'') FROM remediation_requests WHERE id=$1", id).Scan(&status, &note); e != nil {
				t.Fatal(e)
			}
			return status, note
		}

		const approver = "approved by the change board"
		noted, txn := change(approver)
		want := approver + "\n" + protectedmutation.LegacyRollbackNote([]string{txn})
		rollback(noted, host)
		if s, n := read(noted); s != "executed" || n != want {
			t.Fatalf("status=%s note=%q, want executed with %q", s, n, want)
		}
		for _, part := range []string{"Rollback requested before the upgrade did not run.", "This change cannot be rolled back by OpenWatch.", "Kensa transaction: " + txn + ".", `See the v0.9.0 upgrade notes, "Changes applied before the upgrade".`} {
			if !strings.Contains(want, part) {
				t.Fatalf("note %q lacks %q", want, part)
			}
		}
		if strings.Contains(strings.ToLower(want), "kensa rollback") || strings.Contains(want, "--") {
			t.Fatalf("note names a command: %q", want)
		}
		rollback(noted, host)
		if _, n := read(noted); n != want {
			t.Fatalf("a second dropped rollback changed the note to %q", n)
		}

		bare, bareTxn := change("")
		rollback(bare, host)
		if _, n := read(bare); n != protectedmutation.LegacyRollbackNote([]string{bareTxn}) {
			t.Fatalf("note without an approver's note: %q", n)
		}

		elsewhere, _ := change(approver)
		rollback(elsewhere, uuid.New())
		if s, n := read(elsewhere); s != "executed" || n != approver {
			t.Fatalf("a job naming another host changed its request: status=%s note=%q", s, n)
		}
	})
}
