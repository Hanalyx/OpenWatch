//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

func networkMutation(t *testing.T, handler func(gossh.Session), authBarriers ...func(gossh.Context)) (*storeFixture, *Coordinator, *Operation, Claim, *readfixture.Fixture) {
	t.Helper()
	f := newStoreFixture(t, true)
	if e := secretkey.SetEphemeral(); e != nil {
		t.Fatal(e)
	}
	key, e := secretkey.Active()
	if e != nil {
		t.Fatal(e)
	}
	var user uuid.UUID
	if e = f.pool.QueryRow(f.ctx, "SELECT requested_by FROM remediation_requests WHERE id=$1", f.request).Scan(&user); e != nil {
		t.Fatal(e)
	}
	cred := uuid.New()
	encrypted, e := key.Encrypt([]byte("fixture-initial"))
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.pool.Exec(f.ctx, "INSERT INTO credentials(id,scope,name,username,auth_method,encrypted_password,created_by,is_default) VALUES($1,'system','network-mutation','ops','password',$2,$3,true)", cred, encrypted, user); e != nil {
		t.Fatal(e)
	}
	var barrier func(gossh.Context)
	if len(authBarriers) > 1 {
		t.Fatal("too many authentication fixture barriers")
	}
	if len(authBarriers) == 1 {
		barrier = authBarriers[0]
	}
	network := readfixture.AttachWithAuthBarrier(t, f.pool, f.host, cred, handler, barrier)
	f.store.state.deps.Observations = network.Process.Observations()
	c, e := NewCoordinator(f.ctx, MutationDependencies{Store: f.store, Process: network.Process, KnownHosts: knownhosts.NewStore(f.pool), HostKeyMode: owssh.ModeTOFU, Policy: network.Policy, NativeStorePath: filepath.Join(t.TempDir(), "native.sqlite"), Signing: fixtureSigning()})
	if e != nil {
		t.Fatal(e)
	}
	// A synthetic engine return exercises the real owner and adapter. It does not
	// assert native Kensa generated evidence or admit a production variant.
	c.state.prepare = func(*Operation) error { return nil }
	selection, e := owssh.AdapterFixtureMutationSelection(t)
	if e != nil {
		t.Fatal(e)
	}
	limits := owssh.ExecutionLimits{TimeoutMillis: 1000, StdoutBytes: 1 << 20, StderrBytes: 1 << 20}
	c.state.configureClient = func(client *owssh.ProtectedClient) error {
		var e error
		_, e = owssh.ConfigureAdapterFixtureMutationClient(t, client)
		return e
	}
	c.state.selectCommand = func(_ bool, input []byte) (owssh.ManifestSelection, owssh.ExecutionLimits, error) {
		if string(input) != "cat /etc/os-release" {
			return owssh.ManifestSelection{}, owssh.ExecutionLimits{}, ErrCatalogUnavailable
		}
		return selection, limits, nil
	}
	claim, budget := f.claim(t)
	op, e := c.Prepare(f.ctx, claim, budget)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = c.Close() })
	t.Cleanup(func() { _ = op.Close() })
	return f, c, op, claim, network
}

// @spec api-remediation
// @ac AC-32
func TestMutationObservedCommandsCannotEraseEngineFailure(t *testing.T) {
	t.Run("api-remediation/AC-32", func(t *testing.T) {
		for _, mode := range []string{"success", "semantic-failure", "stale-after-freeze", "deleted-account"} {
			t.Run(mode, func(t *testing.T) {
				f, c, op, claim, network := networkMutation(t, func(s gossh.Session) {
					if s.RawCommand() == "cat /etc/os-release" {
						_, _ = fmt.Fprintln(s, "fixture-os")
					} else {
						_, _ = fmt.Fprintln(s, "0")
					}
					_ = s.Exit(0)
				})
				priorScan := uuid.New()
				_, e := f.pool.Exec(f.ctx, `INSERT INTO host_rule_state(host_id,rule_id,current_status,severity,last_scan_id,last_checked_at,first_seen_at,last_changed_at,framework_refs) VALUES($1,'mutation-fixture','fail','critical',$2,now(),now(),now(),'{"fixture":["control"]}')`, f.host, priorScan)
				if e != nil {
					t.Fatal(e)
				}
				sentinel := errors.New("semantic validation failure after complete commands")
				calls := 0
				c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
					calls++
					factory, e := newMutationFactory(o)
					if e != nil {
						return nil, nil, e
					}
					transport, e := factory.Connect(ctx, o.hostConfig())
					if e != nil {
						return nil, nil, e
					}
					defer transport.Close()
					if _, e = transport.Run(ctx, "cat /etc/os-release"); e != nil {
						return nil, nil, e
					}
					result := &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{{TxnID: uuid.New(), Status: "committed", Evidence: []byte(`{"fixture":true}`)}}}
					if mode == "semantic-failure" {
						return result, nil, sentinel
					}
					return result, nil, nil
				}
				displayed, returned := c.Apply(f.ctx, op)
				if mode == "semantic-failure" {
					if !errors.Is(returned, sentinel) {
						t.Fatal(returned)
					}
					displayed.Transactions[0].Status = "committed"
				} else if returned != nil {
					t.Fatal(returned)
				}
				out, finished := op.Finish(nil)
				if mode == "semantic-failure" && !errors.Is(finished, sentinel) {
					t.Fatal("caller discarded error", finished)
				}
				frozen, e := f.store.FreezeTerminal(claim, out)
				if e != nil {
					t.Fatal(e)
				}
				if !frozen.state.input.Report.RemoteComplete || !frozen.state.input.Report.RecordingComplete {
					t.Fatal("real command/settlement report incomplete", frozen.state.input.Report)
				}
				if mode == "stale-after-freeze" {
					if _, e = f.pool.Exec(f.ctx, "UPDATE credentials SET username='changed' WHERE name='network-mutation'"); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "deleted-account" {
					if _, e = f.pool.Exec(f.ctx, "DELETE FROM credentials WHERE name='network-mutation'"); e != nil {
						t.Fatal(e)
					}
				}
				result, e := f.store.Finalize(f.ctx, claim, frozen)
				if e != nil {
					t.Fatal(e)
				}
				d := result.Receipt.state.decision
				var current, severity string
				var lastScan uuid.UUID
				var hold *uuid.UUID
				e = f.pool.QueryRow(f.ctx, "SELECT r.current_status,r.severity,r.last_scan_id,h.active_entry_id FROM host_rule_state r JOIN mutation_host_heads h ON h.host_record_id=r.host_id WHERE r.host_id=$1", f.host).Scan(&current, &severity, &lastScan, &hold)
				if e != nil {
					t.Fatal(e)
				}
				if mode == "success" {
					if d.Disposition != "completed" || !d.ProjectCurrent || current != "pass" || hold != nil {
						t.Fatal("valid success not projected", d, current, hold)
					}
				} else {
					if d.QueueStatus != "failed" || d.ProjectCurrent || current != "fail" {
						t.Fatal("failed input promoted", d, current)
					}
					if (mode == "stale-after-freeze" || mode == "deleted-account") && (d.Disposition != "stale_origin" || hold == nil) {
						t.Fatal("stale hold cleared", d, hold)
					}
				}
				if lastScan != priorScan || severity != "critical" {
					t.Fatal("current corpus metadata replaced", lastScan, severity)
				}
				if calls != 1 || network.Execs.Load() != 2 || network.Authentications.Load() != 1 {
					t.Fatal("unexpected transmission/replay", calls, network.Execs.Load(), network.Authentications.Load())
				}
			})
		}
	})
}

// @spec system-kensa-executor
// @ac AC-38
func TestMutationKnownGuardLossStopsLogin(t *testing.T) {
	t.Run("system-kensa-executor/AC-38", func(t *testing.T) {
		f, c, op, _, network := networkMutation(t, func(s gossh.Session) { _, _ = fmt.Fprintln(s, "0"); _ = s.Exit(0) })
		c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			factory, e := newMutationFactory(o)
			if e != nil {
				return nil, nil, e
			}
			pid := o.state.guard.state.tx.Conn().PgConn().PID()
			if _, e = f.pool.Exec(f.ctx, "SELECT pg_terminate_backend($1)", pid); e != nil {
				return nil, nil, e
			}
			select {
			case <-o.state.guard.Done():
			case <-time.After(2 * time.Second):
				t.Fatal("guard loss not observed")
			}
			transport, e := factory.Connect(context.WithoutCancel(ctx), o.hostConfig())
			if transport != nil {
				_ = transport.Close()
			}
			if e == nil {
				t.Error("known guard loss still admitted protected login")
			}
			return nil, nil, e
		}
		_, e := c.Apply(f.ctx, op)
		if e == nil {
			t.Fatal("guard failure lost")
		}
		if network.Authentications.Load() != 0 {
			t.Fatal("secret transmitted after guard loss", network.Authentications.Load())
		}
	})
}

// @spec system-kensa-executor
// @ac AC-38
func TestMutationCompensationAndDetachedRecapture(t *testing.T) {
	t.Run("system-kensa-executor/AC-38", func(t *testing.T) {
		for _, mode := range []string{"inline-compensation", "caller-cancel", "short-deadline", "account-edit", "hard-refusal"} {
			t.Run(mode, func(t *testing.T) {
				f, c, op, _, network := networkMutation(t, func(s gossh.Session) {
					if s.RawCommand() == "cat /etc/os-release" {
						_, _ = fmt.Fprintln(s, "fixture-os")
					} else {
						_, _ = fmt.Fprintln(s, "0")
					}
					_ = s.Exit(0)
				})
				caller, cancel := context.WithCancel(f.ctx)
				defer cancel()
				if mode == "short-deadline" {
					var done context.CancelFunc
					caller, done = context.WithTimeout(caller, time.Second)
					defer done()
				}
				originalBounds := op.state.budget.Bounds()
				sentinel := errors.New("semantic failure retained after compensation")
				c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
					factory, e := newMutationFactory(o)
					if e != nil {
						return nil, nil, e
					}
					transport, e := factory.Connect(ctx, o.hostConfig())
					if e != nil {
						return nil, nil, e
					}
					defer transport.Close()
					if _, e = transport.Run(ctx, "cat /etc/os-release"); e != nil {
						return nil, nil, e
					}
					switch mode {
					case "caller-cancel":
						cancel()
						<-ctx.Done()
					case "short-deadline":
						<-ctx.Done()
					case "account-edit":
						if _, e = f.pool.Exec(f.ctx, "UPDATE credentials SET username='changed' WHERE name='network-mutation'"); e != nil {
							return nil, nil, e
						}
					case "hard-refusal":
						if _, e = transport.Run(ctx, "unreviewed command"); e == nil {
							t.Error("unsupported command accepted")
						}
					}
					_, e = transport.Run(context.WithoutCancel(ctx), "cat /etc/os-release")
					if mode == "inline-compensation" {
						if e != nil {
							t.Error("original authority lost during inline compensation", e)
						}
					} else if e == nil {
						t.Error("detached cleanup regained transmission", mode)
					}
					if mode != "inline-compensation" {
						if _, next := transport.Run(context.Background(), "cat /etc/os-release"); next == nil {
							t.Error("later recapture ignored hard failure")
						}
					}
					return &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{{TxnID: uuid.New(), Status: "partially_applied", Evidence: []byte(`{"partial":true}`)}}}, nil, errors.Join(sentinel, e)
				}
				_, e := c.Apply(caller, op)
				if !errors.Is(e, sentinel) {
					t.Fatal("engine semantic failure dropped", e)
				}
				expected := int64(2)
				if mode == "inline-compensation" {
					expected = 3
				}
				if network.Execs.Load() != expected || network.Authentications.Load() != 1 {
					t.Fatal("authority or execution replay", mode, network.Execs.Load(), network.Authentications.Load())
				}
				if op.state.budget.Bounds() != originalBounds {
					t.Fatal("cleanup renewed original budget")
				}
				_, e = op.Finish(nil)
				if !errors.Is(e, sentinel) {
					t.Fatal(e)
				}
			})
		}
	})
}
