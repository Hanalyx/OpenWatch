//go:build openwatch_adapter_fixture

package credprotect_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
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
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

// @spec system-kensa-executor
// @ac AC-34
func TestMutationPostEntryContentionDoesNotReplay(t *testing.T) {
	t.Run("system-kensa-executor/AC-34", func(t *testing.T) {
		for _, release := range []bool{true, false} {
			t.Run(fmt.Sprint(release), func(t *testing.T) {
				failures := make(chan error, 4)
				network := readfixture.NewStreaming(t, func(s gossh.Session) {
					if !strings.Contains(s.RawCommand(), "/usr/bin/sudo") {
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
						failures <- errors.New("fixture did not select password sudo")
						_ = s.Exit(255)
						return
					}
					_, _ = fmt.Fprint(s.Stderr(), prompt)
					line, e := bufio.NewReader(s).ReadString('\n')
					if e != nil || len(line) < 2 {
						failures <- errors.New("fixture password line missing")
						_ = s.Exit(255)
						return
					}
					_, _ = fmt.Fprintln(s, "fixture-os")
					_ = s.Exit(0)
				})
				ctx := correlation.Set(context.Background(), "mutation-post-entry-contention")
				store := network.Process.Observations()
				account, e := store.PrepareAccount(ctx, network.Host, network.Credential)
				if e != nil {
					t.Fatal(e)
				}
				command, _, e := owssh.AdapterFixtureMutationDescriptors(t, account, owssh.ExecutionLimits{TimeoutMillis: 30000, StdoutBytes: 1 << 20, StderrBytes: 1 << 20})
				if e != nil {
					t.Fatal(e)
				}
				cp.IssueMutationProfileForAdapter(t, network.Process, account, command)
				var actor uuid.UUID
				if e = network.Pool.QueryRow(ctx, "SELECT created_by FROM hosts WHERE id=$1", network.Host).Scan(&actor); e != nil {
					t.Fatal(e)
				}
				request, other := uuid.New(), uuid.New()
				if _, e = network.Pool.Exec(ctx, "INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'mutation-contender','192.0.2.77',$2)", other, actor); e != nil {
					t.Fatal(e)
				}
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
				first, proceed, second := make(chan struct{}), make(chan struct{}), make(chan struct{})
				var unblock sync.Once
				coordinator, e := protectedmutation.NewAdapterFixtureMutationCoordinator(t, ctx, protectedmutation.MutationDependencies{Store: terminal, Process: network.Process, KnownHosts: knownhosts.NewStore(network.Pool), HostKeyMode: owssh.ModeTOFU, Policy: network.Policy, NativeStorePath: filepath.Join(t.TempDir(), "native.sqlite")}, protectedmutation.AdapterFixtureMutationTwoCommands, protectedmutation.AdapterFixtureMutationBarrier{FirstCommandDone: first, Continue: proceed, SecondCommandStarting: second})
				if e != nil {
					t.Fatal(e)
				}
				defer func() { unblock.Do(func() { close(proceed) }); _ = coordinator.Close() }()
				executor := kensa.NewExecutor(nil, nil).WithMutationCoordinator(coordinator)
				action, e := terminal.Enqueue(ctx, protectedmutation.EnqueueRequest{RequestID: request, Kind: mutationjob.Apply, Actor: audit.SystemActor()})
				if e != nil {
					t.Fatal(e)
				}
				job, jobCtx, e := queue.Dequeue(ctx, network.Pool)
				if e != nil {
					t.Fatal(e)
				}
				verified, e := terminal.VerifyJob(job)
				if e != nil {
					t.Fatal(e)
				}
				budget, e := cp.NewMutationBudget(jobCtx, 12*time.Second)
				if e != nil {
					t.Fatal(e)
				}
				defer budget.Close()
				begun, e := terminal.BindClaim(jobCtx, job, verified, budget)
				if e != nil || begun.RecordOnly {
					t.Fatal(begun.RecordOnly, e)
				}
				op, e := coordinator.Prepare(budget.WorkContext(), begun.Claim, budget)
				if e != nil {
					t.Fatal(e)
				}
				defer func() { _ = op.Close() }()
				done := make(chan error, 1)
				go func() { _, e := executor.ApplyProtected(budget.WorkContext(), op); done <- e }()
				select {
				case <-first:
				case <-time.After(3 * time.Second):
					t.Fatal("first command did not finish")
				}
				admission, e := network.Process.Admission()
				if e != nil {
					t.Fatal(e)
				}
				ring, e := admission.Keyrings.Current(ctx)
				if e != nil {
					t.Fatal(e)
				}
				otherAccount, e := store.PrepareAccount(ctx, other, network.Credential)
				if e != nil {
					t.Fatal(e)
				}
				otherAuth, e := store.PrepareAuthentication(ctx, otherAccount, cp.SecretPassword, &ring)
				if e != nil {
					t.Fatal(e)
				}
				held, e := store.Reserve(ctx, cp.Request{Authentication: otherAuth, Kind: cp.KindOrdinary, Stage: "ssh", Owner: admission.Owner, TTL: time.Minute})
				if e != nil {
					t.Fatal(e)
				}
				defer func() { _, _ = store.Settle(ctx, held.ID, cp.OutcomeNotSubmitted) }()
				unblock.Do(func() { close(proceed) })
				select {
				case <-second:
				case <-time.After(time.Second):
					t.Fatal("second command not attempted")
				}
				select {
				case e := <-done:
					t.Fatal("second command did not wait on real account contention", e)
				case <-time.After(100 * time.Millisecond):
				}
				if network.Execs.Load() != 2 {
					t.Fatal("contending command transmitted", network.Execs.Load())
				}
				if release {
					if _, e = store.Settle(ctx, held.ID, cp.OutcomeNotSubmitted); e != nil {
						t.Fatal(e)
					}
				}
				select {
				case e = <-done:
				case <-time.After(4 * time.Second):
					t.Fatal("contention outlived Work")
				}
				if release && e != nil {
					t.Fatal("released contention failed", e)
				}
				if !release {
					var failure *cp.AttemptFailure
					if !errors.Is(e, cp.ErrSlotBusy) || errors.Is(e, kensa.ErrHostBusy) || !errors.As(e, &failure) || failure.Reason != cp.FailureSlotBusy || failure.Recovery == nil || len(failure.Recovery.Blocking) != 1 || failure.Recovery.Blocking[0] != held.ID {
						t.Fatal("post-entry contention classification/details lost", e, failure)
					}
				}
				outcome, _ := op.Finish(nil)
				if !release && terminal.DeferUnentered(ctx, begun.Claim, outcome, time.Now().Add(time.Second)) == nil {
					t.Fatal("post-entry busy became pre-entry deferral")
				}
				frozen, e := terminal.FreezeTerminal(begun.Claim, outcome)
				if e != nil {
					t.Fatal(e)
				}
				e = budget.Record(func(record context.Context) error {
					_, e := terminal.RecordFrozen(record, begun.Claim, frozen)
					return e
				})
				if e != nil {
					t.Fatal(e)
				}
				var raw []byte
				var status, reason string
				var entries, journals int
				if e = network.Pool.QueryRow(ctx, "SELECT r.input_bytes,q.status,r.reason,(SELECT count(*) FROM mutation_entries),(SELECT count(*) FROM remediation_transactions) FROM mutation_receipts r JOIN job_queue q ON q.id=r.job_id WHERE r.action_id=$1", action.ActionID).Scan(&raw, &status, &reason, &entries, &journals); e != nil {
					t.Fatal(e)
				}
				var input map[string]json.RawMessage
				if json.Unmarshal(raw[len("OW-MUTATION-INPUT/v1\x00"):], &input) != nil {
					t.Fatal("invalid retained input")
				}
				wantStatus, wantExecs := "completed", int64(3)
				if !release {
					wantStatus, wantExecs = "failed", 2
					if reason != "slot_busy" {
						t.Fatal("busy reason lost in terminal input", reason)
					}
				}
				if status != wantStatus || network.Execs.Load() != wantExecs || network.Authentications.Load() != 1 || entries != 1 || journals != 1 {
					t.Fatal("contention repeated an engine or command", status, entries, journals, network.Execs.Load(), network.Authentications.Load())
				}
				select {
				case e := <-failures:
					t.Fatal(e)
				default:
				}
			})
		}
	})
}
