package worker

import (
	"context"
	"path/filepath"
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
	"github.com/jackc/pgx/v5/pgxpool"
)

func mutationRunnerFixture(t *testing.T) (*pgxpool.Pool, *RemediationWorker, context.Context) {
	t.Helper()
	pool := dbtest.FreshPool(t)
	ctx := correlation.Set(context.Background(), "mutation-runner-fixture")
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
	executor := kensa.NewExecutor(nil, nil).WithMutationCoordinator(coordinator)
	worker, e := NewProtectedRemediationWorker(RemediationConfig{Pool: pool, Executor: executor, Service: svc, Writer: writer, QueueKey: queueKey}, coordinator, store)
	if e != nil {
		t.Fatal(e)
	}
	return pool, worker, ctx
}

// @spec system-worker-subcommand
// @ac AC-24
func TestMutationServeRunnerRegistersBeforeRecording(t *testing.T) {
	t.Run("system-worker-subcommand/AC-24", func(t *testing.T) {
		pool, processor, ctx := mutationRunnerFixture(t)
		hold, e := pool.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = hold.Exec(ctx, "SELECT pg_advisory_xact_lock(6162505)"); e != nil {
			t.Fatal(e)
		}
		if _, e = pool.Exec(ctx, `CREATE FUNCTION fixture_reject_barrier() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(6162505); RETURN NEW; END $$; CREATE TRIGGER fixture_reject_barrier BEFORE INSERT ON audit_events FOR EACH ROW WHEN (NEW.action='scheduler.job.hmac_rejected') EXECUTE FUNCTION fixture_reject_barrier()`); e != nil {
			t.Fatal(e)
		}
		if _, e = queue.Enqueue(ctx, pool, RemediationJobType, map[string]any{"version": 1}); e != nil {
			t.Fatal(e)
		}
		parent, cancel := context.WithCancel(ctx)
		runner := New(pool).WithRemediationProcessor(processor)
		t.Cleanup(func() { _ = hold.Rollback(context.Background()); cancel(); runner.Stop() })
		runner.Start(parent)
		deadline := time.Now().Add(3 * time.Second)
		blocked := false
		for time.Now().Before(deadline) {
			if e = pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event='advisory' AND query LIKE '%audit_events%')").Scan(&blocked); e != nil {
				t.Fatal(e)
			}
			if blocked {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !blocked {
			t.Fatal("worker did not reach recording barrier")
		}
		if runner.readSupervisor == nil {
			t.Fatal("real mutation consumer bypassed shared supervisor")
		}
		runner.readSupervisor.mu.Lock()
		registered := len(runner.readSupervisor.scopes)
		runner.readSupervisor.mu.Unlock()
		if registered != 1 {
			t.Fatal("recording began before scope registration", registered)
		}
	})
}
