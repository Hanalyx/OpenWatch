//go:build openwatch_adapter_fixture

package worker

import (
	"context"
	"encoding/json"
	"fmt"
	"hash/fnv"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

type mutationOwnedFixture struct {
	network     *readfixture.Fixture
	processor   *RemediationWorker
	store       *protectedmutation.Store
	coordinator *protectedmutation.Coordinator
	request     uuid.UUID
	enqueued    protectedmutation.EnqueueResult
	ctx         context.Context
	deps        protectedmutation.MutationDependencies
	mode        protectedmutation.AdapterFixtureMutationMode
	config      RemediationConfig
}

// fixtureSigning composes without touching KENSA_SIGNING_KEY.
func fixtureSigning() protectedmutation.Signing {
	return protectedmutation.Signing{KeyID: "fixture-key", Compose: func(compose func() error) (string, error) { return "fixture-key", compose() }}
}

// workerWith builds a second protected worker on the fixture's store and
// network whose coordinator uses signing instead of the fixture's.
func (f *mutationOwnedFixture) workerWith(t *testing.T, signing protectedmutation.Signing) *RemediationWorker {
	t.Helper()
	deps := f.deps
	deps.Signing = signing
	coordinator, e := protectedmutation.NewAdapterFixtureMutationCoordinator(t, f.ctx, deps, f.mode)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = coordinator.Close() })
	config := f.config
	config.Executor = kensa.NewExecutor(nil, nil).WithMutationCoordinator(coordinator)
	w, e := NewProtectedRemediationWorker(config, coordinator, f.store)
	if e != nil {
		t.Fatal(e)
	}
	return w
}

func newMutationOwnedFixture(t *testing.T, mode protectedmutation.AdapterFixtureMutationMode, configure ...func(*protectedmutation.MutationDependencies)) *mutationOwnedFixture {
	t.Helper()
	f := &mutationOwnedFixture{network: readfixture.New(t, func(s gossh.Session) {
		if s.RawCommand() == "cat /etc/os-release" {
			_, _ = fmt.Fprintln(s, "fixture-os")
		} else {
			_, _ = fmt.Fprintln(s, "0")
		}
		_ = s.Exit(0)
	}), request: uuid.New(), ctx: correlation.Set(context.Background(), "mutation-lifecycle-fixture")}
	pool := f.network.Pool
	var user uuid.UUID
	if e := pool.QueryRow(f.ctx, "SELECT created_by FROM hosts WHERE id=$1", f.network.Host).Scan(&user); e != nil {
		t.Fatal(e)
	}
	if _, e := pool.Exec(f.ctx, "INSERT INTO remediation_requests(id,host_id,rule_id,status,requested_by) VALUES($1,$2,'mutation-fixture','approved',$3)", f.request, f.network.Host, user); e != nil {
		t.Fatal(e)
	}
	key := remediationKey(t)
	svc := remediation.NewService(pool, nil)
	writer := transactionlog.NewWriter(pool, nil)
	var e error
	f.store, e = protectedmutation.NewAdapterFixtureMutationStore(t, protectedmutation.Dependencies{Pool: pool, QueueKey: key, Observations: f.network.Process.Observations(), Journal: svc, Current: writer, Feed: notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(pool))})
	if e != nil {
		t.Fatal(e)
	}
	deps := protectedmutation.MutationDependencies{Store: f.store, Process: f.network.Process, KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: f.network.Policy, NativeStorePath: filepath.Join(t.TempDir(), "native.sqlite")}
	deps.Signing = fixtureSigning()
	for _, c := range configure {
		c(&deps)
	}
	f.deps, f.mode = deps, mode
	f.coordinator, e = protectedmutation.NewAdapterFixtureMutationCoordinator(t, f.ctx, deps, mode)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = f.coordinator.Close() })
	executor := kensa.NewExecutor(nil, nil).WithMutationCoordinator(f.coordinator)
	f.config = RemediationConfig{Pool: pool, Executor: executor, Service: svc, Writer: writer, QueueKey: key, Clock: func() time.Time { return time.Now().Add(-remediationBusyBackoff) }}
	f.processor, e = NewProtectedRemediationWorker(f.config, f.coordinator, f.store)
	if e != nil {
		t.Fatal(e)
	}
	f.enqueued, e = f.store.Enqueue(f.ctx, protectedmutation.EnqueueRequest{RequestID: f.request, Kind: mutationjob.Apply, Actor: audit.SystemActor()})
	if e != nil {
		t.Fatal(e)
	}
	return f
}

// @spec system-job-queue
// @ac AC-18
func TestMutationWorkerDefersSameAction(t *testing.T) {
	t.Run("system-job-queue/AC-18", func(t *testing.T) {
		f := newMutationOwnedFixture(t, protectedmutation.AdapterFixtureMutationComplete)
		pool := f.network.Pool
		hold, e := pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = hold.Rollback(f.ctx) }()
		h := fnv.New64a()
		_, _ = h.Write(f.network.Host[:])
		// #nosec G115 -- preserve the signed bigint bit pattern of the production FNV host lock.
		if _, e = hold.Exec(f.ctx, "SELECT pg_advisory_xact_lock($1)", int64(h.Sum64())); e != nil {
			t.Fatal(e)
		}
		job, jobCtx, e := queue.Dequeue(f.ctx, pool)
		if e != nil {
			t.Fatal(e)
		}
		first, e := NewReadSupervisor(f.ctx, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		scope, e := first.ClaimMutation(jobCtx, job, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		f.processor.ProcessMutation(scope, job)
		first.Join()
		var status string
		var originalEnd int64
		var entries int
		if e = pool.QueryRow(f.ctx, "SELECT q.status,a.end_ns,(SELECT count(*) FROM mutation_entries) FROM job_queue q JOIN mutation_actions a ON a.job_id=q.id WHERE q.id=$1", job.ID).Scan(&status, &originalEnd, &entries); e != nil {
			t.Fatal(e)
		}
		if status != "pending" || entries != 0 || f.network.Execs.Load() != 0 || f.network.Authentications.Load() != 0 {
			t.Fatal("pre-entry deferral transmitted", status, entries, f.network.Execs.Load())
		}
		_ = hold.Rollback(f.ctx)
		next, nextCtx, e := queue.Dequeue(f.ctx, pool)
		if e != nil {
			t.Fatal(e)
		}
		if next.ID != job.ID || next.LeaseToken == job.LeaseToken {
			t.Fatal("new action or old lease", next.ID, next.LeaseToken)
		}
		supervisor, e := NewReadSupervisor(f.ctx, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		resumed, e := supervisor.ClaimMutation(nextCtx, next, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		f.processor.ProcessMutation(resumed, next)
		supervisor.Join()
		var end int64
		var claims, receipts int
		if e = pool.QueryRow(f.ctx, "SELECT q.status,a.end_ns,(SELECT count(*) FROM mutation_claims),(SELECT count(*) FROM mutation_receipts) FROM mutation_actions a JOIN job_queue q ON q.id=a.job_id WHERE a.id=$1", f.enqueued.ActionID).Scan(&status, &end, &claims, &receipts); e != nil {
			t.Fatal(e)
		}
		if status != "completed" || end != originalEnd || claims != 2 || receipts != 1 || f.network.Execs.Load() != 2 || f.network.Authentications.Load() != 1 {
			t.Fatal("deferral renewed/replayed", status, end, originalEnd, claims, receipts, f.network.Execs.Load())
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-24
func TestMutationRealRunnerDrain(t *testing.T) {
	t.Run("system-worker-subcommand/AC-24", func(t *testing.T) {
		for _, mode := range []string{"serve", "dedicated"} {
			t.Run(mode, func(t *testing.T) {
				f := newMutationOwnedFixture(t, protectedmutation.AdapterFixtureMutationWait)
				parent, cancel := context.WithCancel(f.ctx)
				defer cancel()
				done := make(chan error, 1)
				if mode == "serve" {
					runner := New(f.network.Pool).WithRemediationProcessor(f.processor)
					runner.Start(parent)
					go func() { <-parent.Done(); runner.Stop(); done <- nil }()
				} else {
					runner := NewScanWorker(Config{Pool: f.network.Pool, Executor: f.processor.executor, Writer: f.processor.writer, QueueKey: f.processor.queueKey, PollInterval: time.Millisecond, RemediationProcessor: f.processor})
					go func() { done <- runner.Run(parent) }()
				}
				deadline := time.Now().Add(5 * time.Second)
				for f.network.Execs.Load() < 2 && time.Now().Before(deadline) {
					time.Sleep(5 * time.Millisecond)
				}
				if f.network.Execs.Load() != 2 {
					t.Fatal("real SSH owner did not enter")
				}
				cancel()
				select {
				case e := <-done:
					t.Fatal("detached engine returned before drain", e)
				case <-time.After(20 * time.Millisecond):
				}
				select {
				case e := <-done:
					if e != nil {
						t.Fatal(e)
					}
				case <-time.After(35 * time.Second):
					t.Fatal("runner did not cancel and join detached mutation")
				}
				var status string
				var raw []byte
				var held int
				if e := f.network.Pool.QueryRow(f.ctx, "SELECT q.status,r.input_bytes,(SELECT count(*) FROM credprotect_submissions WHERE slot_held) FROM job_queue q JOIN mutation_receipts r ON r.job_id=q.id WHERE q.id=$1", f.enqueued.JobID).Scan(&status, &raw, &held); e != nil {
					t.Fatal(e)
				}
				var input struct {
					Execution mutationresult.ExecutionRecord `json:"execution"`
				}
				prefix := len("OW-MUTATION-INPUT/v1\x00")
				if len(raw) < prefix || json.Unmarshal(raw[prefix:], &input) != nil || status != "failed" || !input.Execution.Failure.Canceled || held != 0 {
					t.Fatal("shutdown lost terminal recording", status, held, input.Execution.Failure)
				}
				if f.network.Execs.Load() != 2 || f.network.Authentications.Load() != 1 {
					t.Fatal("shutdown replayed network")
				}
				// Resources remain available until runner work and final recording joined.
				if e := f.coordinator.Close(); e != nil {
					t.Fatal(e)
				}
				f.network.Process.Close()
				if e := f.network.Pool.Ping(f.ctx); e != nil {
					t.Fatal("database closed before consumer joined", e)
				}
			})
		}
	})
}
