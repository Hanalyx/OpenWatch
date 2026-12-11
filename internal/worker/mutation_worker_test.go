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
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
)

type mutationWorkerPolicy struct{}

func (mutationWorkerPolicy) LoadSecurity(context.Context) (systemconfig.SecurityConfig, error) {
	return systemconfig.SecurityConfig{}, nil
}

// @spec api-remediation
// @ac AC-36
func TestProtectedMutationWorkerRejectsLegacy(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		ctx := correlation.Set(context.Background(), "protected-worker-fixture")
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
		calls := 0
		executor := kensa.NewExecutor(nil, nil).WithRemediateFunc(func(context.Context, uuid.UUID, string) (*kensa.RemediationRunResult, kensa.FailureReason, error) {
			calls++
			return nil, "", nil
		}, func(context.Context, uuid.UUID, uuid.UUID) (*kensa.RollbackRunResult, kensa.FailureReason, error) {
			calls++
			return nil, "", nil
		}).WithMutationCoordinator(coordinator)
		cfg := RemediationConfig{Pool: pool, Executor: executor, Service: svc, Writer: writer, QueueKey: queueKey}
		worker, e := NewProtectedRemediationWorker(cfg, coordinator, store)
		if e != nil {
			t.Fatal(e)
		}
		bad := cfg
		bad.Executor = kensa.NewExecutor(nil, nil)
		if _, e = NewProtectedRemediationWorker(bad, coordinator, store); e == nil {
			t.Fatal("foreign Executor accepted")
		}
		body := MarshalRemediationJob(queueKey, RemediationPayload{RequestID: uuid.New(), HostID: uuid.New(), RuleID: "fixture", Action: RemediationActionExecute})
		if _, e = queue.Enqueue(ctx, pool, RemediationJobType, body); e != nil {
			t.Fatal(e)
		}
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
		var status string
		var actions int
		e = pool.QueryRow(ctx, "SELECT status,(SELECT count(*) FROM mutation_actions) FROM job_queue WHERE id=$1", job.ID).Scan(&status, &actions)
		if e != nil || status != "failed" || actions != 0 || calls != 0 {
			t.Fatal(status, actions, calls, e)
		}
	})
}
