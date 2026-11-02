//go:build openwatch_adapter_fixture

package credprotect_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	cp "github.com/Hanalyx/openwatch/internal/credprotect"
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
	"github.com/Hanalyx/openwatch/internal/worker"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-115
func TestMutationDurableVerificationReceiptLedger(t *testing.T) {
	t.Run("system-credential-protection/AC-115", func(t *testing.T) {
		var network *readfixture.Fixture
		var once sync.Once
		failures := make(chan error, 1)
		network = readfixture.NewStreaming(t, func(s gossh.Session) {
			if !strings.Contains(s.RawCommand(), "/usr/bin/sudo") {
				once.Do(func() {
					ctx, cancel := context.WithTimeout(s.Context(), 3*time.Second)
					defer cancel()
					e := func() error {
						admission, e := network.Process.Admission()
						if e != nil {
							return e
						}
						ring, e := admission.Keyrings.Current(ctx)
						if e != nil {
							return e
						}
						account, e := admission.Store.PrepareAccount(ctx, network.Host, network.Credential)
						if e != nil {
							return e
						}
						auth, e := admission.Store.PrepareAuthentication(ctx, account, cp.SecretPassword, &ring)
						if e != nil {
							return e
						}
						sub, e := admission.Store.Reserve(ctx, cp.Request{Authentication: auth, Kind: cp.KindOrdinary, Stage: "synthetic-other-failure", Owner: admission.Owner, TTL: time.Minute})
						if e != nil {
							return e
						}
						if _, e = admission.Store.Settle(ctx, sub.ID, cp.OutcomeUnsuccessful); e != nil {
							return e
						}
						var actor uuid.UUID
						if e = network.Pool.QueryRow(ctx, "SELECT created_by FROM hosts WHERE id=$1", network.Host).Scan(&actor); e != nil {
							return e
						}
						_, e = admission.Store.RequestVerification(ctx, auth, actor)
						return e
					}()
					if e != nil {
						failures <- e
					}
				})
				_, _ = fmt.Fprintln(s, "1000")
				_ = s.Exit(0)
				return
			}
			args := s.Command()
			prompt := ""
			for i, a := range args {
				if a == "-p" && i+1 < len(args) {
					prompt = args[i+1]
				}
			}
			if prompt == "" {
				failures <- fmt.Errorf("sudo fixture did not select password mode")
				_ = s.Exit(255)
				return
			}
			_, _ = fmt.Fprint(s.Stderr(), prompt)
			line, e := bufio.NewReader(s).ReadString('\n')
			if e != nil || len(line) < 2 {
				failures <- fmt.Errorf("missing single password line")
				_ = s.Exit(255)
				return
			}
			if !strings.Contains(s.RawCommand(), "'-v'") {
				_, _ = fmt.Fprintln(s, "fixture-os")
			}
			_ = s.Exit(0)
		})
		ctx := correlation.Set(context.Background(), "durable-mutation-verification")
		store := network.Process.Observations()
		account, e := store.PrepareAccount(ctx, network.Host, network.Credential)
		if e != nil {
			t.Fatal(e)
		}
		limits := owssh.ExecutionLimits{TimeoutMillis: 30000, StdoutBytes: 1 << 20, StderrBytes: 1 << 20}
		command, verify, e := owssh.AdapterFixtureMutationDescriptors(t, account, limits)
		if e != nil {
			t.Fatal(e)
		}
		cp.IssueMutationProfileForAdapter(t, network.Process, account, command)
		cp.IssueMutationProfileForAdapter(t, network.Process, account, verify)
		var actor uuid.UUID
		if e = network.Pool.QueryRow(ctx, "SELECT created_by FROM hosts WHERE id=$1", network.Host).Scan(&actor); e != nil {
			t.Fatal(e)
		}
		request := uuid.New()
		if _, e = network.Pool.Exec(ctx, "INSERT INTO remediation_requests(id,host_id,rule_id,status,requested_by) VALUES($1,$2,'mutation-fixture','approved',$3)", request, network.Host, actor); e != nil {
			t.Fatal(e)
		}
		key := make([]byte, 32)
		for i := range key {
			key[i] = 31
		}
		svc := remediation.NewService(network.Pool, nil)
		writer := transactionlog.NewWriter(network.Pool, nil)
		terminal, e := protectedmutation.NewAdapterFixtureMutationStore(t, protectedmutation.Dependencies{Pool: network.Pool, QueueKey: key, Observations: store, Journal: svc, Current: writer, Feed: notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(network.Pool))})
		if e != nil {
			t.Fatal(e)
		}
		coordinator, e := protectedmutation.NewAdapterFixtureMutationCoordinator(t, ctx, protectedmutation.MutationDependencies{Store: terminal, Process: network.Process, KnownHosts: knownhosts.NewStore(network.Pool), HostKeyMode: owssh.ModeTOFU, Policy: network.Policy, NativeStorePath: filepath.Join(t.TempDir(), "native.sqlite")}, protectedmutation.AdapterFixtureMutationComplete)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = coordinator.Close() }()
		executor := kensa.NewExecutor(nil, nil).WithMutationCoordinator(coordinator)
		processor, e := worker.NewProtectedRemediationWorker(worker.RemediationConfig{Pool: network.Pool, Executor: executor, Service: svc, Writer: writer, QueueKey: key}, coordinator, terminal)
		if e != nil {
			t.Fatal(e)
		}
		action, e := terminal.Enqueue(ctx, protectedmutation.EnqueueRequest{RequestID: request, Kind: mutationjob.Apply, Actor: audit.SystemActor()})
		if e != nil {
			t.Fatal(e)
		}
		job, jobCtx, e := queue.Dequeue(ctx, network.Pool)
		if e != nil {
			t.Fatal(e)
		}
		supervisor, e := worker.NewReadSupervisor(ctx, time.Second)
		if e != nil {
			t.Fatal(e)
		}
		scope, e := supervisor.ClaimMutation(jobCtx, job, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		processor.ProcessMutation(scope, job)
		supervisor.Join()
		select {
		case e := <-failures:
			t.Fatal(e)
		default:
		}
		var raw []byte
		var decision string
		var links int
		if e = network.Pool.QueryRow(ctx, "SELECT input_bytes,decision,(SELECT count(*) FROM mutation_submission_links WHERE action_id=$1) FROM mutation_receipts WHERE action_id=$1", action.ActionID).Scan(&raw, &decision, &links); e != nil {
			t.Fatal(e)
		}

		// Decode the exact retained ledger, not a caller's display result.
		var document map[string]json.RawMessage
		if e = json.Unmarshal(raw[len("OW-MUTATION-INPUT/v1\x00"):], &document); e != nil {
			t.Fatal(e)
		}
		var report struct {
			Commands    []map[string]any  `json:"commands"`
			Settlements []json.RawMessage `json:"settlements"`
		}
		if e = json.Unmarshal(document["report"], &report); e != nil {
			t.Fatal(e)
		}
		if decision != "completed" || links != 3 || len(report.Settlements) != 3 || len(report.Commands) != 3 {
			t.Fatal("verification receipt missing", decision, links, len(report.Settlements), len(report.Commands))
		}
		if report.Commands[1]["mode"] != "verification" || report.Commands[1]["invocation_sha256"] != fmt.Sprintf("%x", verify.Digest) {
			t.Fatal("verification command identity missing", report.Commands[1])
		}
		if network.Execs.Load() != 3 || network.Authentications.Load() != 1 {
			t.Fatal("verification replayed operations", network.Execs.Load(), network.Authentications.Load())
		}
	})
}
