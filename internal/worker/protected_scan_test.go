package worker

import (
	"context"
	"crypto/rand"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/drift"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/scanresult"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/Hanalyx/openwatch/internal/scanterminal"
	"github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type scanReadPolicy struct{}

func (*scanReadPolicy) LoadSecurity(context.Context) (systemconfig.SecurityConfig, error) {
	return systemconfig.SecurityConfig{}, nil
}

type protectedScanFixture struct {
	pool     *pgxpool.Pool
	worker   *ScanWorker
	terminal *scanterminal.Store
	reads    *kensa.ReadCoordinator
	process  *credprotect.Process
	calls    atomic.Int64
	host     uuid.UUID
	key      []byte
	wrapper  *secretkey.Key
}

func protectedScan(t *testing.T) *protectedScanFixture {
	t.Helper()
	f := &protectedScanFixture{pool: dbtest.FreshPool(t), key: make([]byte, 32)}
	if _, err := rand.Read(f.key); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, secretkey.KeySize)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	if err := secretkey.LoadFromFile(path); err != nil {
		t.Fatal(err)
	}
	key, err := secretkey.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	f.wrapper = key
	f.process, err = credprotect.StartProcess(context.Background(), f.pool, key)
	if f.process != nil {
		t.Cleanup(f.process.Close)
	}
	if err != nil {
		t.Fatal(err)
	}
	f.host = seedHost(t, f.pool, seedUser(t, f.pool))
	f.reads, err = kensa.NewReadCoordinator(kensa.ReadDependencies{Process: f.process, Store: f.process.Observations(), KnownHosts: knownhosts.NewStore(f.pool), HostKeyMode: owssh.ModeTOFU, Policy: &scanReadPolicy{}})
	if err != nil {
		t.Fatal(err)
	}
	f.terminal, err = scanterminal.New(scanterminal.Dependencies{Pool: f.pool, QueueKey: f.key, Observations: f.process.Observations(), History: scanresult.NewWriter(nil), Current: transactionlog.NewWriter(nil, nil), Schedule: scheduler.NewService(nil, scheduler.LoadResult{}, nil, nil), Drift: drift.NewService(nil, nil, drift.DefaultThresholds(), nil), Feed: notifyfeed.NewProjector(notifyfeed.NewStore(nil))})
	if err != nil {
		t.Fatal(err)
	}
	executor := kensa.NewExecutor(nil, nil).WithScanFunc(func(context.Context, *kensa.ReadOperation) (*kensa.Result, kensa.FailureReason, error) {
		f.calls.Add(1)
		return nil, "", kensa.ErrKensaInternal
	})
	f.worker, err = NewProtectedScanWorker(Config{Pool: f.pool, QueueKey: f.key, Executor: executor, PollInterval: time.Millisecond}, f.reads, f.terminal)
	if err != nil {
		t.Fatal(err)
	}
	return f
}
func (f *protectedScanFixture) claim(t *testing.T) (*queue.Job, context.Context) {
	t.Helper()
	id := enqueueScanJob(t, f.pool, f.host, f.key)
	if err := scanruns.Insert(context.Background(), f.pool, scanruns.Run{ID: id, HostID: f.host, TriggerSource: scanruns.TriggerScheduled}); err != nil {
		t.Fatal(err)
	}
	j, ctx, err := queue.Dequeue(context.Background(), f.pool)
	if err != nil {
		t.Fatal(err)
	}
	return j, ctx
}

// @spec system-worker-subcommand
// @ac AC-20
func TestProtectedScanRefusalAtomicAndReplay(t *testing.T) {
	t.Run("system-worker-subcommand/AC-20", func(t *testing.T) {
		f := protectedScan(t)
		j, ctx := f.claim(t)
		s, err := NewReadSupervisor(context.Background(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Join()
		scope, err := s.Claim(ctx, j, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		f.worker.ProcessScan(scope, j)
		var state, run, decision string
		var backoff, history, current, receipts int
		if err = f.pool.QueryRow(ctx, `SELECT q.status,r.status,t.decision,(SELECT count(*) FROM host_backoff_state),(SELECT count(*) FROM scan_results),(SELECT count(*) FROM host_rule_state),(SELECT count(*) FROM scan_terminal_receipts) FROM job_queue q JOIN scan_runs r ON r.id=q.id JOIN scan_terminal_receipts t ON t.scan_id=q.id WHERE q.id=$1`, j.ID).Scan(&state, &run, &decision, &backoff, &history, &current, &receipts); err != nil {
			t.Fatal(err)
		}
		if state != "failed" || run != "failed" || decision != "refused" || backoff != 0 || history != 0 || current != 0 || receipts != 1 || f.calls.Load() != 0 {
			t.Fatalf("refusal state=%s run=%s decision=%s backoff=%d history=%d current=%d receipts=%d engine=%d", state, run, decision, backoff, history, current, receipts, f.calls.Load())
		}
		// Reprocessing the retained signed claim reads its receipt and starts no scan.
		scope, err = s.Claim(ctx, j, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		f.worker.ProcessScan(scope, j)
		if f.calls.Load() != 0 {
			t.Fatal("receipt replay repeated Kensa")
		}
		if err = f.pool.QueryRow(ctx, "SELECT count(*) FROM scan_terminal_receipts").Scan(&receipts); err != nil || receipts != 1 {
			t.Fatalf("replay receipts=%d err=%v", receipts, err)
		}
	})
}

func TestProtectedScanConstructorRefusesMissingOwners(t *testing.T) {
	if _, err := NewProtectedScanWorker(Config{}, nil, nil); err == nil {
		t.Fatal("missing owners accepted")
	}
}

// @spec system-worker-subcommand
// @ac AC-02
func TestProtectedScanRejectsUnsignedHostAuthority(t *testing.T) {
	t.Run("system-worker-subcommand/AC-02", func(t *testing.T) {
		f := protectedScan(t)
		f.key = make([]byte, 32)
		j, ctx := f.claim(t)
		s, err := NewReadSupervisor(context.Background(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Join()
		scope, err := s.Claim(ctx, j, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		f.worker.ProcessScan(scope, j)
		var state, run string
		var heads, receipts, audits int
		err = f.pool.QueryRow(ctx, `SELECT q.status,r.status,(SELECT count(*) FROM scan_read_heads),(SELECT count(*) FROM scan_terminal_receipts),(SELECT count(*) FROM audit_events WHERE action='scheduler.job.hmac_rejected') FROM job_queue q JOIN scan_runs r ON r.id=q.id WHERE q.id=$1`, j.ID).Scan(&state, &run, &heads, &receipts, &audits)
		if err != nil {
			t.Fatal(err)
		}
		if state != "failed" || run != "failed" || heads != 0 || receipts != 0 || audits != 1 || f.calls.Load() != 0 {
			t.Fatalf("unsigned state=%s run=%s heads=%d receipts=%d audits=%d engine=%d", state, run, heads, receipts, audits, f.calls.Load())
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestProtectedScanSignalsAndCountersFollowReceipt(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		f := protectedScan(t)
		j, ctx := f.claim(t)
		var signals atomic.Int64
		f.worker.signal = func(_ context.Context, signal scanterminal.Signal) {
			var claimed bool
			if err := f.pool.QueryRow(ctx, "SELECT signal_claimed_at IS NOT NULL FROM scan_terminal_receipts WHERE scan_id=$1", j.ID).Scan(&claimed); err != nil {
				t.Error(err)
			}
			if !claimed || signal.ScanID != j.ID || signal.HostID != f.host || signal.Sequence != 1 || signal.Decision != scanterminal.DispositionRefused {
				t.Errorf("uncommitted or mismatched signal: %+v", signal)
			}
			signals.Add(1)
		}
		supervisor, err := NewReadSupervisor(context.Background(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer supervisor.Join()
		for i := 0; i < 2; i++ {
			scope, err := supervisor.Claim(ctx, j, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			f.worker.ProcessScan(scope, j)
			if signals.Load() != 1 || f.worker.completedCount.Load() != 1 {
				t.Fatalf("pass %d signals=%d terminal counter=%d", i, signals.Load(), f.worker.completedCount.Load())
			}
		}
	})
}
