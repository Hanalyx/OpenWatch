package scanterminal

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash/fnv"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/drift"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/scanresult"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func fixture(t *testing.T) (*Store, *pgxpool.Pool, *queue.Job, context.Context) {
	return fixtureRun(t, true)
}
func fixtureWithoutRun(t *testing.T) (*Store, *pgxpool.Pool, *queue.Job, context.Context) {
	return fixtureRun(t, false)
}
func fixtureRun(t *testing.T, insertRun bool) (*Store, *pgxpool.Pool, *queue.Job, context.Context) {
	t.Helper()
	pool := dbtest.FreshPool(t)
	ctx := correlation.Set(context.Background(), "scan-terminal-fixture")
	key := bytes.Repeat([]byte{17}, 32)
	owner, host := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, "INSERT INTO users(id,username,email,password_hash) VALUES($1,'terminal','terminal@example.test','test-only')", owner); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'terminal','192.0.2.8',$2)", host, owner); err != nil {
		t.Fatal(err)
	}
	payload := scheduler.JobPayload{HostID: host, PolicyVersion: "test-v1", EnqueuedAt: time.Now().UTC()}
	tag := scheduler.Sign(key, payload)
	id, err := queue.Enqueue(ctx, pool, "scan", map[string]any{"host_id": host, "policy_version": payload.PolicyVersion, "enqueued_at": payload.EnqueuedAt.Format(time.RFC3339Nano), "hmac": hex.EncodeToString(tag[:])})
	if err != nil {
		t.Fatal(err)
	}
	if insertRun {
		if err = scanruns.Insert(ctx, pool, scanruns.Run{ID: id, HostID: host, TriggerSource: scanruns.TriggerScheduled}); err != nil {
			t.Fatal(err)
		}
	}
	job, jobCtx, err := queue.Dequeue(ctx, pool)
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(Dependencies{Pool: pool, QueueKey: key, Observations: credprotect.New(pool), History: scanresult.NewWriter(nil), Current: transactionlog.NewWriter(nil, nil), Schedule: scheduler.NewService(nil, scheduler.LoadResult{}, nil, nil), Drift: drift.NewService(nil, nil, drift.DefaultThresholds(), nil), Feed: notifyfeed.NewProjector(notifyfeed.NewStore(nil))})
	if err != nil {
		t.Fatal(err)
	}
	return store, pool, job, jobCtx
}

// @spec system-worker-subcommand
// @ac AC-21
func TestVerifiedClaimAndTicket(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, pool, job, ctx := fixture(t)
		bad := *job
		bad.Payload = []byte(`{"host_id":"not-a-host"}`)
		if _, err := s.VerifyJob(&bad); err == nil {
			t.Fatal("unsigned payload accepted")
		}
		verified, err := s.VerifyJob(job)
		if err != nil {
			t.Fatal(err)
		}
		bad = *job
		bad.LeaseToken = uuid.New()
		if _, err = s.BindClaim(ctx, &bad, verified); err == nil {
			t.Fatal("changed claim accepted")
		}
		claim, err := s.BindClaim(ctx, job, verified)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = json.Marshal(claim); err == nil {
			t.Fatal("claim serialized")
		}
		if _, err = s.IssueTicket(ctx, nil, claim); err == nil {
			t.Fatal("unguarded ticket")
		}
		guard, err := s.AcquireGuard(ctx, claim)
		if err != nil {
			t.Fatal(err)
		}
		defer guard.Close()
		hash := fnv.New64a()
		_, _ = hash.Write(claim.state.host[:])
		var held bool
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", int64(hash.Sum64())).Scan(&held); err != nil { //nolint:gosec // match the signed bit pattern of the production advisory key
			t.Fatal(err)
		}
		_ = tx.Rollback(ctx)
		if held {
			t.Fatal("guard uses a different worker lock namespace")
		}
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				ticket, e := s.IssueTicket(ctx, guard, claim)
				if e != nil {
					t.Error(e)
					return
				}
				if ticket.state.sequence != 1 {
					t.Error("same claim minted another sequence")
				}
			}()
		}
		wg.Wait()
		var issued, claims int
		if err = pool.QueryRow(ctx, "SELECT issued_seq,(SELECT count(*) FROM scan_read_claims WHERE host_record_id=$1) FROM scan_read_heads WHERE host_record_id=$1", claim.state.host).Scan(&issued, &claims); err != nil || issued != 1 || claims != 1 {
			t.Fatalf("sequence %d claims %d: %v", issued, claims, err)
		}
		if _, err = pool.Exec(ctx, "UPDATE job_queue SET lease_token=$2 WHERE id=$1", job.ID, uuid.New()); err != nil {
			t.Fatal(err)
		}
		if _, err = s.IssueTicket(ctx, guard, claim); !errors.Is(err, queue.ErrLeaseLost) {
			t.Fatalf("obsolete claim got ticket: %v", err)
		}
		if err = guard.Close(); err != nil {
			t.Fatal(err)
		}
		if _, err = s.IssueTicket(ctx, guard, claim); err == nil {
			t.Fatal("closed guard accepted")
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestScanGuardLoss(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, pool, job, ctx := fixture(t)
		verified, err := s.VerifyJob(job)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := s.BindClaim(ctx, job, verified)
		if err != nil {
			t.Fatal(err)
		}
		guard, err := s.AcquireGuard(ctx, claim)
		if err != nil {
			t.Fatal(err)
		}
		defer guard.Close()
		// Terminate only this test's explicitly owned guard backend.
		if _, err = pool.Exec(ctx, "SELECT pg_terminate_backend($1)", guard.state.tx.Conn().PgConn().PID()); err != nil {
			t.Fatal(err)
		}
		select {
		case <-guard.Done():
		case <-time.After(3 * time.Second):
			t.Fatal("lost advisory guard did not cancel work")
		}
		if _, err = s.IssueTicket(ctx, guard, claim); err == nil {
			t.Fatal("lost guard issued ticket")
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestTicketRejectsForeignRetainedClaim(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, pool, job, ctx := fixture(t)
		verified, err := s.VerifyJob(job)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := s.BindClaim(ctx, job, verified)
		if err != nil {
			t.Fatal(err)
		}
		foreign := uuid.New()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err = tx.Exec(ctx, "INSERT INTO scan_read_heads(host_record_id) VALUES($1)", foreign); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, "UPDATE scan_read_heads SET issued_seq=1 WHERE host_record_id=$1", foreign); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, "INSERT INTO scan_read_claims(id,scan_id,lease_token,host_record_id,sequence) VALUES($1,$2,$3,$4,1)", uuid.New(), job.ID, job.LeaseToken, foreign); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		guard, err := s.AcquireGuard(ctx, claim)
		if err != nil {
			t.Fatal(err)
		}
		defer guard.Close()
		if _, err = s.IssueTicket(ctx, guard, claim); !errors.Is(err, ErrInvalid) {
			t.Fatalf("foreign retained claim accepted: %v", err)
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestGuardLostDuringTicketWait(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, pool, job, base := fixture(t)
		ctx, cancel := context.WithTimeout(base, 8*time.Second)
		defer cancel()
		verified, err := s.VerifyJob(job)
		if err != nil {
			t.Fatal(err)
		}
		claim, err := s.BindClaim(ctx, job, verified)
		if err != nil {
			t.Fatal(err)
		}
		guard, err := s.AcquireGuard(ctx, claim)
		if err != nil {
			t.Fatal(err)
		}
		defer guard.Close()
		pid := guard.state.tx.Conn().PgConn().PID()
		if _, err = pool.Exec(ctx, "INSERT INTO scan_read_heads(host_record_id) VALUES($1)", claim.HostID()); err != nil {
			t.Fatal(err)
		}
		blocker, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = blocker.Rollback(ctx) }()
		if _, err = blocker.Exec(ctx, "SELECT host_record_id FROM scan_read_heads WHERE host_record_id=$1 FOR UPDATE", claim.HostID()); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() { _, e := s.IssueTicket(ctx, guard, claim); done <- e }()
		for {
			var waiting bool
			if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND query LIKE 'UPDATE scan_read_heads SET issued_seq%')`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting {
				break
			}
			select {
			case e := <-done:
				t.Fatalf("ticket returned before barrier: %v", e)
			case <-ctx.Done():
				t.Fatal("ticket did not wait on the held head")
			case <-time.After(5 * time.Millisecond):
			}
		}
		if _, err = pool.Exec(ctx, "SELECT pg_terminate_backend($1)", pid); err != nil {
			t.Fatal(err)
		}
		if err = blocker.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if err = <-done; !errors.Is(err, ErrGuardLost) {
			t.Fatalf("ticket survived guard loss during head wait: %v", err)
		}
		var n int
		if err = pool.QueryRow(ctx, "SELECT count(*) FROM scan_read_claims WHERE scan_id=$1", job.ID).Scan(&n); err != nil || n != 0 {
			t.Fatalf("lost guard committed claim: %d %v", n, err)
		}
	})
}
