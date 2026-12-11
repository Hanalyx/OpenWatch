//go:build openwatch_adapter_fixture

// @spec system-credential-protection

package credprotect

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type retryWorkerReport struct {
	Owner  Owner
	Status RetryQueueStatus
}

func startRetryWorker(t *testing.T, f *fixture) (*nativeWorker, retryWorkerReport) {
	t.Helper()
	cmd := exec.CommandContext(boundedCtx(t), os.Args[0], "-test.run=^TestSettlementRetryWorker$", "-test.timeout=25s")
	cmd.Env = append(os.Environ(), "OPENWATCH_RETRY_WORKER=1", "OPENWATCH_RETRY_WORKER_DSN="+f.pool.Config().ConnString())
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = input.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	w := &nativeWorker{cmd: cmd, input: input, output: json.NewDecoder(output), raw: output}
	var report retryWorkerReport
	if err := w.output.Decode(&report); err != nil {
		t.Fatal(err)
	}
	if !report.Owner.complete() || report.Owner.PID != cmd.Process.Pid {
		t.Fatal("invalid worker owner")
	}
	w.owner = report.Owner
	return w, report
}

// TestSettlementRetryWorker is a child with real process memory and registration.
// Recording always rolls back, so killing it cannot race a successful commit.
func TestSettlementRetryWorker(t *testing.T) {
	if os.Getenv("OPENWATCH_RETRY_WORKER") != "1" {
		return
	}
	ctx := boundedCtx(t)
	pool, err := pgxpool.New(ctx, os.Getenv("OPENWATCH_RETRY_WORKER_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store := New(pool)
	owner, err := store.RegisterOwner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	q := retryQueue(t, New(commitFault{pool: pool}), RetryQueueConfig{})
	out, in := json.NewEncoder(os.Stdout), json.NewDecoder(os.Stdin)
	if err := out.Encode(retryWorkerReport{Owner: owner, Status: q.Status()}); err != nil {
		t.Fatal(err)
	}
	var id uuid.UUID
	if err := in.Decode(&id); err != nil {
		t.Fatal(err)
	}
	enqueueRetry(t, q, id, OutcomeVerified)
	go func() { _ = q.Run(ctx) }()
	if err := out.Encode(retryWorkerReport{Owner: owner, Status: q.Status()}); err != nil {
		t.Fatal(err)
	}
	// The parent kills this process. No graceful drain or local journal runs.
	if err := in.Decode(&id); err != nil {
		t.Fatal(err)
	}
}

// @ac AC-54
func TestSettlementQueue_ProcessCrash(t *testing.T) {
	t.Run("system-credential-protection/AC-54", func(t *testing.T) {
		f := newFixture(t)
		worker, initial := startRetryWorker(t, f)
		if initial.Status.Pending != 0 {
			t.Fatal("new process has entries")
		}
		c, h := f.cred("ops"), f.host()
		req := f.req(c, h, pw(1), KindVerification)
		req.Owner = worker.owner
		sub, err := f.store.Reserve(context.Background(), req)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.store.Fence(context.Background(), sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
			t.Fatal(err)
		}
		before := f.releaseSnapshot()
		if err := json.NewEncoder(worker.input).Encode(sub.ID); err != nil {
			t.Fatal(err)
		}
		var queued retryWorkerReport
		if err := worker.output.Decode(&queued); err != nil {
			t.Fatal(err)
		}
		if queued.Status.Pending != 1 {
			t.Fatal("child did not retain settlement")
		}
		if err := worker.cmd.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		if err := worker.cmd.Wait(); err == nil {
			t.Fatal("child was not killed")
		}
		f.wantReleaseSnapshot(before)
		_, restarted := startRetryWorker(t, f)
		if restarted.Owner.Registration == worker.owner.Registration || restarted.Status.Pending != 0 || restarted.Status.RecordingFailures != 0 {
			t.Fatal("restart kept queue state or owner registration")
		}
		// Registration is the only restart write. The unresolved row stays held.
		delete(before, "credprotect_owner_registrations")
		after := f.releaseSnapshot()
		delete(after, "credprotect_owner_registrations")
		for table, rows := range before {
			if after[table] != rows {
				t.Fatalf("restart changed %s", table)
			}
		}
		if !f.slotHeld(sub.ID) || f.submissionField(sub.ID, "outcome") != nil {
			t.Fatal("restart completed the attempt")
		}
		native := fixtureView(New(f.pool, WithClock(f.clock)), f)
		if r, err := native.ReleaseIfTerminated(context.Background(), sub.ID); err != nil || !r.Released {
			t.Fatalf("native proof: %+v %v", r, err)
		}
		if f.slotHeld(sub.ID) || f.count(`SELECT count(*) FROM credprotect_termination_proofs WHERE submission_id=$1`, sub.ID) != 1 || f.count(`SELECT count(*) FROM credprotect_recoveries`) != 0 {
			t.Fatal("proof did not release restrictively")
		}
		f.wantMode(c, h, pw(1), ModeBlocked)
	})
}
