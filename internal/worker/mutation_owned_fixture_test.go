//go:build openwatch_adapter_fixture

package worker

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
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

// @spec api-remediation
// @ac AC-22
func TestProtectedMutationWorkerOwnedOutcome(t *testing.T) {
	t.Run("api-remediation/AC-22", func(t *testing.T) {
		for _, mode := range []protectedmutation.AdapterFixtureMutationMode{protectedmutation.AdapterFixtureMutationComplete, protectedmutation.AdapterFixtureMutationPartialError} {
			t.Run(fmt.Sprint(mode), func(t *testing.T) {
				network := readfixture.New(t, func(s gossh.Session) {
					if s.RawCommand() == "cat /etc/os-release" {
						_, _ = fmt.Fprintln(s, "fixture-os")
					} else {
						_, _ = fmt.Fprintln(s, "0")
					}
					_ = s.Exit(0)
				})
				ctx := correlation.Set(context.Background(), "owned-mutation-worker")
				var actor uuid.UUID
				if e := network.Pool.QueryRow(ctx, "SELECT created_by FROM hosts WHERE id=$1", network.Host).Scan(&actor); e != nil {
					t.Fatal(e)
				}
				request := uuid.New()
				if _, e := network.Pool.Exec(ctx, "INSERT INTO remediation_requests(id,host_id,rule_id,status,requested_by) VALUES($1,$2,'mutation-fixture','approved',$3)", request, network.Host, actor); e != nil {
					t.Fatal(e)
				}
				key := remediationKey(t)
				svc := remediation.NewService(network.Pool, nil)
				writer := transactionlog.NewWriter(network.Pool, nil)
				store, e := protectedmutation.NewAdapterFixtureMutationStore(t, protectedmutation.Dependencies{Pool: network.Pool, QueueKey: key, Observations: network.Process.Observations(), Journal: svc, Current: writer, Feed: notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(network.Pool))})
				if e != nil {
					t.Fatal(e)
				}
				coordinator, e := protectedmutation.NewAdapterFixtureMutationCoordinator(t, ctx, protectedmutation.MutationDependencies{Store: store, Process: network.Process, KnownHosts: knownhosts.NewStore(network.Pool), HostKeyMode: owssh.ModeTOFU, Policy: network.Policy, NativeStorePath: filepath.Join(t.TempDir(), "native.sqlite")}, mode)
				if e != nil {
					t.Fatal(e)
				}
				defer coordinator.Close()
				executor := kensa.NewExecutor(nil, nil).WithMutationCoordinator(coordinator)
				processor, e := NewProtectedRemediationWorker(RemediationConfig{Pool: network.Pool, Executor: executor, Service: svc, Writer: writer, QueueKey: key}, coordinator, store)
				if e != nil {
					t.Fatal(e)
				}
				enqueued, e := store.Enqueue(ctx, protectedmutation.EnqueueRequest{RequestID: request, Kind: mutationjob.Apply, Actor: audit.SystemActor()})
				if e != nil {
					t.Fatal(e)
				}
				job, jobCtx, e := queue.Dequeue(ctx, network.Pool)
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
				processor.ProcessMutation(scope, job)
				supervisor.Join()
				var status, jobStatus string
				var journals, receipts, entries int
				e = network.Pool.QueryRow(ctx, `SELECT r.status,q.status,(SELECT count(*) FROM remediation_transactions WHERE request_id=r.id),(SELECT count(*) FROM mutation_receipts WHERE action_id=$2),(SELECT count(*) FROM mutation_entries WHERE action_id=$2) FROM remediation_requests r JOIN job_queue q ON q.id=$3 WHERE r.id=$1`, request, enqueued.ActionID, enqueued.JobID).Scan(&status, &jobStatus, &journals, &receipts, &entries)
				if e != nil {
					t.Fatal(e)
				}
				expectedStatus, expectedJob := "executed", "completed"
				if mode == protectedmutation.AdapterFixtureMutationPartialError {
					expectedStatus, expectedJob = "failed", "failed"
				}
				if status != expectedStatus || jobStatus != expectedJob || journals != 1 || receipts != 1 || entries != 1 {
					t.Fatalf("terminal %s %s journal=%d receipts=%d entries=%d", status, jobStatus, journals, receipts, entries)
				}
				// Rebound delivery keeps the original identity and cannot repeat a command.
				duplicate, e := store.Enqueue(ctx, protectedmutation.EnqueueRequest{RequestID: request, Kind: mutationjob.Apply, Actor: audit.SystemActor()})
				if e != nil || !duplicate.Existing || duplicate.ActionID != enqueued.ActionID || duplicate.JobID != enqueued.JobID {
					t.Fatal(duplicate, e)
				}
				rebound, e := NewReadSupervisor(ctx, time.Second)
				if e != nil {
					t.Fatal(e)
				}
				second, e := rebound.ClaimMutation(jobCtx, job, time.Minute)
				if e != nil {
					t.Fatal(e)
				}
				processor.ProcessMutation(second, job)
				supervisor.Join()
				if network.Execs.Load() != 2 || network.Authentications.Load() != 1 {
					t.Fatal("replayed engine", network.Execs.Load(), network.Authentications.Load())
				}
			})
		}
	})
}
