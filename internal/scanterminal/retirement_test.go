package scanterminal

import (
	"context"
	"encoding/hex"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/google/uuid"
)

// @spec system-worker-subcommand
// @ac AC-21
func TestStaleScanRetirementPreservesGuardAndToken(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		if ok, e := s.RetireOne(ctx); e != nil || ok {
			t.Fatalf("fresh claim retired: %v %v", ok, e)
		}
		v, e := s.VerifyJob(j)
		if e != nil {
			t.Fatal(e)
		}
		c, e := s.BindClaim(ctx, j, v)
		if e != nil {
			t.Fatal(e)
		}
		g, e := s.AcquireGuard(ctx, c)
		if e != nil {
			t.Fatal(e)
		}
		defer g.Close()
		if _, e = s.IssueTicket(ctx, g, c); e != nil {
			t.Fatal(e)
		}
		if _, e = p.Exec(ctx, "UPDATE job_queue SET locked_at=clock_timestamp()-interval '20 minutes' WHERE id=$1", j.ID); e != nil {
			t.Fatal(e)
		}
		bounded, cancel := context.WithTimeout(ctx, time.Second)
		defer cancel()
		if ok, e := s.RetireOne(bounded); e != nil || ok {
			t.Fatalf("live guard retired: %v %v", ok, e)
		}
		if e = g.Close(); e != nil {
			t.Fatal(e)
		}
		if ok, e := s.RetireOne(ctx); e != nil || !ok {
			t.Fatalf("orphan not retired: %v %v", ok, e)
		}
		var status, run, reason, decision string
		var token uuid.UUID
		var backoff, results int
		var terminal int64
		e = p.QueryRow(ctx, `SELECT q.status,r.status,r.failure_reason,t.decision,t.lease_token,h.terminal_seq,(SELECT count(*) FROM host_backoff_state),(SELECT count(*) FROM scan_results) FROM job_queue q JOIN scan_runs r ON r.id=q.id JOIN scan_terminal_receipts t ON t.scan_id=q.id JOIN scan_read_heads h ON h.host_record_id=t.host_record_id WHERE q.id=$1`, j.ID).Scan(&status, &run, &reason, &decision, &token, &terminal, &backoff, &results)
		if e != nil {
			t.Fatal(e)
		}
		if status != "failed" || run != "failed" || reason != "recording_unknown" || decision != "failed" || token != j.LeaseToken || terminal != 1 || backoff != 0 || results != 0 {
			t.Fatalf("retirement status=%s run=%s reason=%s decision=%s old_token=%v terminal=%d backoff=%d results=%d", status, run, reason, decision, token == j.LeaseToken, terminal, backoff, results)
		}
		if ok, e := s.RetireOne(ctx); e != nil || ok {
			t.Fatalf("retirement repeated: %v %v", ok, e)
		}
		if r, ok, e := s.Lookup(ctx, c); e != nil || !ok || r.Decision() != DispositionFailed {
			t.Fatalf("retained receipt unreadable: %v %v", ok, e)
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestStaleScanRetirementRollsBackAllWrites(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		if _, e := p.Exec(ctx, "UPDATE job_queue SET locked_at=clock_timestamp()-interval '20 minutes' WHERE id=$1", j.ID); e != nil {
			t.Fatal(e)
		}
		if _, e := p.Exec(ctx, `CREATE FUNCTION refuse_retirement() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture receipt failure'; END $$; CREATE TRIGGER refuse_retirement BEFORE INSERT ON scan_terminal_receipts FOR EACH ROW EXECUTE FUNCTION refuse_retirement()`); e != nil {
			t.Fatal(e)
		}
		if ok, e := s.RetireOne(ctx); e == nil || ok {
			t.Fatalf("partial retirement succeeded: %v %v", ok, e)
		}
		var status, run string
		var token uuid.UUID
		var receipts, audits int
		e := p.QueryRow(ctx, `SELECT q.status,r.status,q.lease_token,(SELECT count(*) FROM scan_terminal_receipts),(SELECT count(*) FROM audit_events WHERE action='scan.failed') FROM job_queue q JOIN scan_runs r ON r.id=q.id WHERE q.id=$1`, j.ID).Scan(&status, &run, &token, &receipts, &audits)
		if e != nil {
			t.Fatal(e)
		}
		if status != "processing" || run != "queued" || token != j.LeaseToken || receipts != 0 || audits != 0 {
			t.Fatalf("partial retirement changed state: %s %s %v %d %d", status, run, token == j.LeaseToken, receipts, audits)
		}
		if _, e = p.Exec(ctx, "DROP TRIGGER refuse_retirement ON scan_terminal_receipts"); e != nil {
			t.Fatal(e)
		}
		if ok, e := s.RetireOne(ctx); e != nil || !ok {
			t.Fatalf("restored retirement: %v %v", ok, e)
		}
		if _, e = p.Exec(ctx, "UPDATE job_queue SET status='processing',lease_token=$2,locked_at=clock_timestamp() WHERE id=$1", j.ID, uuid.New()); e != nil {
			t.Fatal(e)
		}
		if ok, e := s.RetireOne(ctx); e != nil || ok {
			t.Fatalf("fresh replacement retired: %v %v", ok, e)
		}
		if _, e = s.BindClaim(ctx, j, mustVerifyRetirement(t, s, j)); e != queue.ErrLeaseLost {
			t.Fatalf("old claim over replacement: %v", e)
		}
	})
}
func mustVerifyRetirement(t *testing.T, s *Store, j *queue.Job) VerifiedScanPayload {
	t.Helper()
	v, e := s.VerifyJob(j)
	if e != nil {
		t.Fatal(e)
	}
	return v
}

// @spec system-worker-subcommand
// @ac AC-21
func TestStaleScanRetirementSkipsActiveOldest(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, e := s.BindClaim(ctx, j, mustVerifyRetirement(t, s, j))
		if e != nil {
			t.Fatal(e)
		}
		guard, e := s.AcquireGuard(ctx, c)
		if e != nil {
			t.Fatal(e)
		}
		defer guard.Close()
		other := uuid.New()
		if _, e = p.Exec(ctx, "INSERT INTO hosts(id,hostname,ip_address,created_by) SELECT $1,'retirement-other','192.0.2.9',created_by FROM hosts WHERE id=$2", other, c.HostID()); e != nil {
			t.Fatal(e)
		}
		payload := scheduler.JobPayload{HostID: other, PolicyVersion: "test-v1", EnqueuedAt: time.Now().UTC()}
		tag := scheduler.Sign(s.state.deps.QueueKey, payload)
		id, e := queue.Enqueue(ctx, p, "scan", map[string]any{"host_id": other, "policy_version": payload.PolicyVersion, "enqueued_at": payload.EnqueuedAt, "hmac": hex.EncodeToString(tag[:])})
		if e != nil {
			t.Fatal(e)
		}
		if e = scanruns.Insert(ctx, p, scanruns.Run{ID: id, HostID: other, TriggerSource: scanruns.TriggerScheduled}); e != nil {
			t.Fatal(e)
		}
		next, _, e := queue.Dequeue(ctx, p)
		if e != nil || next.ID != id {
			t.Fatalf("second claim: %v", e)
		}
		if _, e = p.Exec(ctx, "UPDATE job_queue SET locked_at=clock_timestamp()-CASE WHEN id=$1 THEN interval '30 minutes' ELSE interval '20 minutes' END WHERE id IN ($1,$2)", j.ID, id); e != nil {
			t.Fatal(e)
		}
		if ok, e := s.RetireOne(ctx); e != nil || !ok {
			t.Fatalf("active oldest starved independent orphan: %v %v", ok, e)
		}
		var first, second string
		if e = p.QueryRow(ctx, "SELECT a.status,b.status FROM job_queue a CROSS JOIN job_queue b WHERE a.id=$1 AND b.id=$2", j.ID, id).Scan(&first, &second); e != nil {
			t.Fatal(e)
		}
		if first != "processing" || second != "failed" {
			t.Fatalf("wrong claim retired: %s %s", first, second)
		}
	})
}

func TestStaleScanRetirementRechecksAgeUnderQueueLock(t *testing.T) {
	s, p, j, ctx := fixture(t)
	c, e := s.BindClaim(ctx, j, mustVerifyRetirement(t, s, j))
	if e != nil {
		t.Fatal(e)
	}
	guard, e := s.AcquireGuard(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	defer guard.Close()
	if e = p.QueryRow(ctx, "UPDATE job_queue SET locked_at=clock_timestamp()-interval '20 minutes' WHERE id=$1 RETURNING locked_at", j.ID).Scan(&j.LockedAt); e != nil {
		t.Fatal(e)
	}
	frozen, e := s.freezeRetirement(ctx, c, *j, time.Now().UTC())
	if e != nil {
		t.Fatal(e)
	}
	if _, e = p.Exec(ctx, "UPDATE job_queue SET locked_at=clock_timestamp() WHERE id=$1", j.ID); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Finalize(ctx, c, frozen); e != queue.ErrLeaseLost {
		t.Fatalf("fresh claim retired after selection: %v", e)
	}
	var receipts int
	if e = p.QueryRow(ctx, "SELECT count(*) FROM scan_terminal_receipts").Scan(&receipts); e != nil || receipts != 0 {
		t.Fatalf("recheck wrote receipt: %d %v", receipts, e)
	}
}
