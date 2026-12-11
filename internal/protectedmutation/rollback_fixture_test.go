//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

// seedNativeRollbackRecord writes a synthetic fixture into the real SQLite
// schema. It does not claim the native engine produced or signed the evidence.
func seedNativeRollbackRecord(t *testing.T, c *Coordinator, op *Operation, id uuid.UUID) mutationresult.Transaction {
	t.Helper()
	s, e := pkgkensa.DefaultWithTransportFactory(context.Background(), c.state.deps.NativeStorePath, &mutationFactory{op})
	if e != nil {
		t.Fatal(e)
	}
	if e = s.Close(); e != nil {
		t.Fatal(e)
	}
	db, e := sql.Open("sqlite", c.state.deps.NativeStorePath)
	if e != nil {
		t.Fatal(e)
	}
	defer db.Close()
	now := time.Now().UTC()
	host := op.hostConfig()
	pre := kensaapi.PreState{StepIndex: 0, Mechanism: "fixture", Capturable: true, Data: map[string]any{"value": "original"}, CapturedAt: now}
	step := kensaapi.StepResult{StepIndex: 0, Mechanism: "fixture", Capturable: true, Success: true}
	env := kensaapi.EvidenceEnvelope{SchemaVersion: "fixture", TransactionID: id, RuleID: "mutation-fixture", HostID: host.Hostname, FleetID: op.HostID().String(), StartedAt: now, FinishedAt: now, PreStateBundle: []kensaapi.PreState{pre}, ApplySteps: []kensaapi.StepResult{step}, Decision: kensaapi.StatusCommitted}
	envelope, e := json.Marshal(env)
	if e != nil {
		t.Fatal(e)
	}
	data, _ := json.Marshal(pre.Data)
	_, e = db.Exec(`INSERT INTO transactions(id,rule_id,host_id,fleet_id,status,transactional,started_at,finished_at,envelope_json,envelope_sig) VALUES(?,?,?,?,?,1,?,?,?,?)`, id.String(), "mutation-fixture", host.Hostname, op.HostID().String(), "committed", now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), string(envelope), []byte("fixture-not-a-signature"))
	if e != nil {
		t.Fatal(e)
	}
	_, e = db.Exec(`INSERT INTO pre_states(transaction_id,step_index,mechanism,capturable,state_json,captured_at) VALUES(?,0,'fixture',1,?,?)`, id.String(), string(data), now.Format(time.RFC3339Nano))
	if e != nil {
		t.Fatal(e)
	}
	return mutationresult.Transaction{TxnID: id, Status: "committed", Evidence: envelope, Steps: []mutationresult.Step{{Index: 0, Mechanism: "fixture", Capturable: true, Success: true}}, PreStates: []mutationresult.PreState{{Index: 0, Mechanism: "fixture", Capturable: true, Data: pre.Data}}}
}
func preparedRollback(t *testing.T, prepare bool, staged ...bool) (*storeFixture, *Coordinator, *Operation, Claim, *sql.DB) {
	t.Helper()
	f, c, txn := appliedRollbackTarget(t, documentVersion, len(staged) > 0 && staged[0])
	_, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, TargetTxnID: txn, Kind: mutationjob.Rollback, Actor: audit.SystemActor()})
	if e != nil {
		t.Fatal(e)
	}
	c.state.selectVariant = func(*Operation) (*kensaapi.Rule, error) { return &kensaapi.Rule{ID: "mutation-fixture"}, nil }
	if prepare {
		c.state.prepare = prepareNative
	} else {
		c.state.prepare = func(*Operation) error { return nil }
	}
	claim, budget := f.claimPending(t)
	op, e := c.Prepare(f.ctx, claim, budget)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = op.Close() })
	db, e := sql.Open("sqlite", c.state.deps.NativeStorePath)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = db.Close() })
	return f, c, op, claim, db
}

// appliedRollbackTarget finalizes an apply whose one committed transaction
// is retained natively, and returns its recovery handle. Receipts are
// written at the given document version.
func appliedRollbackTarget(t *testing.T, version int, staged bool) (*storeFixture, *Coordinator, uuid.UUID) {
	t.Helper()
	f, c, source, sourceClaim, _ := networkMutation(t, func(s gossh.Session) {
		if s.RawCommand() == "cat /etc/os-release" {
			_, _ = fmt.Fprintln(s, "fixture-os")
		} else {
			_, _ = fmt.Fprintln(s, "0")
		}
		_ = s.Exit(0)
	})
	f.store.state.documentVersion = version
	txn := uuid.New()
	result := seedNativeRollbackRecord(t, c, source, txn)
	if staged {
		result.Status = "staged"
	}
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
		return &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{result}}, nil, nil
	}
	if _, e := c.Apply(f.ctx, source); e != nil {
		t.Fatal(e)
	}
	out, e := source.Finish(nil)
	if e != nil {
		t.Fatal(e)
	}
	frozen, e := f.store.FreezeTerminal(sourceClaim, out)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.store.Finalize(f.ctx, sourceClaim, frozen); e != nil {
		t.Fatal(e)
	}
	_ = source.Close()
	return f, c, txn
}

// @spec api-remediation
// @ac AC-34
func TestMutationNativeRollbackTargetChanges(t *testing.T) {
	t.Run("api-remediation/AC-34", func(t *testing.T) {
		for _, mode := range []string{"file-loss", "changed-prestate", "changed-prestate-before-capture", "zero-reversible"} {
			t.Run(mode, func(t *testing.T) {
				f, c, op, claim, db := preparedRollback(t, mode != "changed-prestate-before-capture")
				switch mode {
				case "file-loss":
					if e := os.Rename(c.state.deps.NativeStorePath, c.state.deps.NativeStorePath+".moved"); e != nil {
						t.Fatal(e)
					}
				case "changed-prestate", "changed-prestate-before-capture":
					if _, e := db.Exec("UPDATE pre_states SET state_json=? WHERE transaction_id=?", `{"value":"redirected"}`, claim.state.payload.TargetTxnID.String()); e != nil {
						t.Fatal(e)
					}
				case "zero-reversible":
					if _, e := db.Exec("DELETE FROM pre_states WHERE transaction_id=?", claim.state.payload.TargetTxnID.String()); e != nil {
						t.Fatal(e)
					}
				}
				if mode == "changed-prestate-before-capture" {
					if e := prepareNative(op); e == nil {
						t.Fatal("native pre-state substituted for retained apply evidence")
					}
					return
				}
				calls := 0
				c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
					calls++
					return nil, &mutationresult.RollbackResult{Status: "rolled_back"}, nil
				}
				if _, e := c.Rollback(f.ctx, op); e == nil || calls != 0 {
					t.Fatal("changed native target entered", mode, calls, e)
				}
				var entries int
				if e := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mutation_entries WHERE action_id=$1", claim.state.payload.ActionID).Scan(&entries); e != nil || entries != 0 {
					t.Fatal(entries, e)
				}
			})
		}
	})
}

// @spec api-remediation
// @ac AC-34
func TestMutationStaleRollbackPreservesApply(t *testing.T) {
	t.Run("api-remediation/AC-34", func(t *testing.T) {
		for _, mode := range []string{"restored", "partial-error", "stale-success"} {
			t.Run(mode, func(t *testing.T) {
				f, c, op, claim, _ := preparedRollback(t, true)
				var original []byte
				if e := f.pool.QueryRow(f.ctx, "SELECT convert_to(row_to_json(t)::text,'UTF8') FROM remediation_transactions t WHERE request_id=$1", f.request).Scan(&original); e != nil {
					t.Fatal(e)
				}
				sentinel := errors.New("restore incomplete")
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
					if mode == "partial-error" {
						return nil, &mutationresult.RollbackResult{Status: "partially_restored", Evidence: []byte(` { "partial" : true } `)}, sentinel
					}
					return nil, &mutationresult.RollbackResult{Status: "rolled_back", Evidence: []byte(`{"restored":true}`)}, nil
				}
				_, e := c.Rollback(f.ctx, op)
				if mode == "partial-error" {
					if !errors.Is(e, sentinel) {
						t.Fatal(e)
					}
				} else if e != nil {
					t.Fatal(e)
				}
				out, _ := op.Finish(nil)
				frozen, e := f.store.FreezeTerminal(claim, out)
				if e != nil {
					t.Fatal(e)
				}
				if mode == "stale-success" {
					if _, e = f.pool.Exec(f.ctx, "UPDATE credentials SET username='changed' WHERE name='network-mutation'"); e != nil {
						t.Fatal(e)
					}
				}
				result, e := f.store.Finalize(f.ctx, claim, frozen)
				if e != nil {
					t.Fatal(e)
				}
				d := result.Receipt.state.decision
				if mode == "restored" {
					if d.Disposition != "restored" || d.RequestAfter != "rolled_back" {
						t.Fatal(d)
					}
				} else if d.QueueStatus != "failed" || d.RequestAfter != "executed" {
					t.Fatal("rollback failure promoted", d)
				}
				if mode == "stale-success" && (d.Disposition != "stale_origin" || d.ClearHold) {
					t.Fatal(d)
				}
				var retained []byte
				if e = f.pool.QueryRow(f.ctx, "SELECT convert_to(row_to_json(t)::text,'UTF8') FROM remediation_transactions t WHERE request_id=$1", f.request).Scan(&retained); e != nil || string(retained) != string(original) {
					t.Fatal("original apply evidence changed", e)
				}
				if calls != 1 {
					t.Fatal("rollback replayed", calls)
				}
			})
		}
	})
}

// @spec api-remediation
// @ac AC-34
func TestMutationStagedRollbackEntry(t *testing.T) {
	t.Run("api-remediation/AC-34", func(t *testing.T) {
		f, c, op, claim, _ := preparedRollback(t, true, true)
		calls := 0
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			calls++
			return nil, nil, errors.New("synthetic restore stopped")
		}
		_, _ = c.Rollback(f.ctx, op)
		if calls != 1 {
			t.Fatal("staged target cannot enter", calls)
		}
		var entries int
		if e := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mutation_entries WHERE action_id=$1", claim.state.payload.ActionID).Scan(&entries); e != nil || entries != 1 {
			t.Fatal(entries, e)
		}
	})
}
