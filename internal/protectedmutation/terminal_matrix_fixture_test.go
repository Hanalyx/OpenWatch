//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func mutationTerminalFixture(t *testing.T, failed bool) (*storeFixture, *Coordinator, *Operation, Claim, FrozenTerminal) {
	t.Helper()
	f, c, op, claim, _ := networkMutation(t, func(s gossh.Session) {
		if s.RawCommand() == "cat /etc/os-release" {
			_, _ = fmt.Fprintln(s, "fixture-os")
		} else {
			_, _ = fmt.Fprintln(s, "0")
		}
		_ = s.Exit(0)
	})
	if _, e := f.pool.Exec(f.ctx, "INSERT INTO user_roles(user_id,role_id) SELECT requested_by,'security_admin' FROM remediation_requests WHERE id=$1", f.request); e != nil {
		t.Fatal(e)
	}
	if _, e := f.pool.Exec(f.ctx, `INSERT INTO host_rule_state(host_id,rule_id,current_status,severity,last_scan_id,last_checked_at,first_seen_at,last_changed_at,framework_refs) VALUES($1,'mutation-fixture','fail','critical',$2,now(),now(),now(),'{"fixture":["control"]}')`, f.host, uuid.New()); e != nil {
		t.Fatal(e)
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
		result := &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{{TxnID: uuid.New(), Status: "committed", Evidence: []byte(`{"ordinal":0}`)}, {TxnID: uuid.New(), Status: "committed", Evidence: []byte(`{"ordinal":1}`)}}}
		if failed {
			return result, nil, errors.New("synthetic semantic failure")
		}
		return result, nil, nil
	}
	_, _ = c.Apply(f.ctx, op)
	out, _ := op.Finish(nil)
	frozen, e := f.store.FreezeTerminal(claim, out)
	if e != nil {
		t.Fatal(e)
	}
	return f, c, op, claim, frozen
}
func mutationTerminalSnapshot(t *testing.T, f *storeFixture) []byte {
	t.Helper()
	var raw []byte
	e := f.pool.QueryRow(f.ctx, `SELECT jsonb_build_object('request',(SELECT to_jsonb(r) FROM remediation_requests r WHERE id=$1),'queue',(SELECT to_jsonb(q) FROM job_queue q WHERE id=(SELECT job_id FROM mutation_actions WHERE request_id=$1 LIMIT 1)),'head',(SELECT to_jsonb(h) FROM mutation_host_heads h WHERE host_record_id=$2),'journal',(SELECT COALESCE(jsonb_agg(to_jsonb(j) ORDER BY id),'[]') FROM remediation_transactions j),'receipt',(SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY action_id),'[]') FROM mutation_receipts r),'links',(SELECT COALESCE(jsonb_agg(to_jsonb(l) ORDER BY id),'[]') FROM mutation_submission_links l),'current',(SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY rule_id),'[]') FROM host_rule_state s),'transactions',(SELECT COALESCE(jsonb_agg(to_jsonb(t) ORDER BY id),'[]') FROM transactions t),'audit',(SELECT COALESCE(jsonb_agg(to_jsonb(a) ORDER BY id),'[]') FROM audit_events a),'feed',(SELECT COALESCE(jsonb_agg(to_jsonb(n) ORDER BY id),'[]') FROM notifications n))::text`, f.request, f.host).Scan(&raw)
	if e != nil {
		t.Fatal(e)
	}
	return raw
}

// @spec api-remediation
// @ac AC-28
func TestMutationAtomicFailureMatrix(t *testing.T) {
	t.Run("api-remediation/AC-28", func(t *testing.T) {
		for _, failed := range []bool{false, true} {
			t.Run(fmt.Sprint(failed), func(t *testing.T) {
				f, _, _, claim, frozen := mutationTerminalFixture(t, failed)
				for _, point := range []struct{ table, event string }{{"remediation_transactions", "INSERT"}, {"mutation_submission_links", "INSERT"}, {"remediation_requests", "UPDATE"}, {"audit_events", "INSERT"}, {"job_queue", "UPDATE"}, {"mutation_receipts", "INSERT"}, {"mutation_host_heads", "UPDATE"}, {"commit", "INSERT"}, {"host_rule_state", "UPDATE"}, {"transactions", "INSERT"}, {"notifications", "INSERT"}} {
					if failed && (point.table == "host_rule_state" || point.table == "transactions") || !failed && point.table == "notifications" {
						continue
					}
					for _, zero := range []bool{false, true} {
						if point.table == "commit" && zero {
							continue
						}
						t.Run(fmt.Sprintf("%s/zero=%t", point.table, zero), func(t *testing.T) {
							before := mutationTerminalSnapshot(t, f)
							body := "RAISE EXCEPTION 'fixture terminal writer failure';"
							if zero {
								body = "RETURN NULL;"
							}
							prefix := fmt.Sprintf("CREATE FUNCTION fixture_atomic_failure() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN %s END $$;", body)
							table := point.table
							trigger := fmt.Sprintf("CREATE TRIGGER aaa_fixture_atomic_failure BEFORE %s ON %s FOR EACH ROW EXECUTE FUNCTION fixture_atomic_failure()", point.event, table)
							if table == "commit" {
								table = "mutation_receipts"
								trigger = "CREATE CONSTRAINT TRIGGER fixture_atomic_failure AFTER INSERT ON mutation_receipts DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fixture_atomic_failure()"
							}
							if _, e := f.pool.Exec(f.ctx, prefix+trigger); e != nil {
								t.Fatal(e)
							}
							if _, e := f.store.Finalize(f.ctx, claim, frozen); e == nil {
								t.Error("failed writer committed success")
							}
							if string(before) != string(mutationTerminalSnapshot(t, f)) {
								t.Fatal("failed writer left terminal effects")
							}
							name := "aaa_fixture_atomic_failure"
							if point.table == "commit" {
								name = "fixture_atomic_failure"
							}
							if _, e := f.pool.Exec(f.ctx, fmt.Sprintf("DROP TRIGGER %s ON %s;DROP FUNCTION fixture_atomic_failure()", name, table)); e != nil {
								t.Fatal(e)
							}
						})
					}
				}
				first, e := f.store.Finalize(f.ctx, claim, frozen)
				if e != nil {
					t.Fatal("restored control", e)
				}
				before := mutationTerminalSnapshot(t, f)
				second, e := f.store.Finalize(f.ctx, claim, frozen)
				if e != nil || !second.Replayed || first.Receipt.Decision() != second.Receipt.Decision() {
					t.Fatal("receipt replay", second.Replayed, e)
				}
				if string(before) != string(mutationTerminalSnapshot(t, f)) {
					t.Fatal("matching retry rewrote effects")
				}
			})
		}
	})
}

// @spec system-transaction-log-writer
// @ac AC-18
func TestMutationTerminalUsesSuppliedTransaction(t *testing.T) {
	t.Run("system-transaction-log-writer/AC-18", func(t *testing.T) {
		f, _, _, claim, frozen := mutationTerminalFixture(t, false)
		// The operation already holds one guard connection. The terminal can use
		// only one other connection; any pooled writer blocks this bounded test.
		cfg := f.pool.Config()
		cfg.MaxConns = 2
		pool, e := pgxpool.NewWithConfig(f.ctx, cfg)
		if e != nil {
			t.Fatal(e)
		}
		defer pool.Close()
		// Move the existing guard to this two-connection owner using the same FNV
		// namespace, after releasing only its fixture connection.
		if e = claim.state.guard.Close(); e != nil {
			t.Fatal(e)
		}
		f.store.state.deps.Pool = pool
		f.store.state.deps.Journal = remediation.NewService(pool, nil)
		f.store.state.deps.Current = transactionlog.NewWriter(pool, nil)
		f.store.state.deps.Feed = notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(pool))
		guard, held, e := f.store.TryGuard(f.ctx, claim)
		if e != nil || !held {
			t.Fatal(held, e)
		}
		defer guard.Close()
		claim.state.guard = guard
		ctx, cancel := context.WithTimeout(f.ctx, 2*time.Second)
		defer cancel()
		if _, e = f.store.Finalize(ctx, claim, frozen); e != nil {
			t.Fatal("terminal acquired a pooled writer", e)
		}
	})
}

// @spec system-current-corpus
// @ac AC-26
func TestMutationCurrentCorpusIdentity(t *testing.T) {
	t.Run("system-current-corpus/AC-26", func(t *testing.T) {
		for _, failed := range []bool{false, true} {
			t.Run(fmt.Sprint(failed), func(t *testing.T) {
				f, _, _, claim, frozen := mutationTerminalFixture(t, failed)
				if _, e := f.pool.Exec(f.ctx, `INSERT INTO host_rule_state(host_id,rule_id,current_status,severity,last_scan_id,last_checked_at,first_seen_at,last_changed_at,framework_refs) VALUES($1,'untouched-fixture','fail','low',$2,now(),now(),now(),'{"fixture":["other"]}')`, f.host, uuid.New()); e != nil {
					t.Fatal(e)
				}
				var before, other []byte
				if e := f.pool.QueryRow(f.ctx, "SELECT to_jsonb(r)::text FROM host_rule_state r WHERE host_id=$1 AND rule_id='mutation-fixture'", f.host).Scan(&before); e != nil {
					t.Fatal(e)
				}
				if e := f.pool.QueryRow(f.ctx, "SELECT to_jsonb(r)::text FROM host_rule_state r WHERE host_id=$1 AND rule_id='untouched-fixture'", f.host).Scan(&other); e != nil {
					t.Fatal(e)
				}
				result, e := f.store.Finalize(f.ctx, claim, frozen)
				if e != nil {
					t.Fatal(e)
				}
				var state, severity string
				var count int
				var scan uuid.UUID
				var refs, afterOther []byte
				if e = f.pool.QueryRow(f.ctx, "SELECT current_status,severity,last_scan_id,framework_refs,(SELECT count(*) FROM host_rule_state WHERE host_id=$1) FROM host_rule_state WHERE host_id=$1 AND rule_id='mutation-fixture'", f.host).Scan(&state, &severity, &scan, &refs, &count); e != nil {
					t.Fatal(e)
				}
				var prior struct {
					LastScan uuid.UUID `json:"last_scan_id"`
				}
				if json.Unmarshal(before, &prior) != nil {
					t.Fatal("invalid fixture prior")
				}
				if count != 2 || severity != "critical" || scan != prior.LastScan || !equalJSON(refs, []byte(`{"fixture":["control"]}`)) {
					t.Fatal("mutation invented corpus identity", count, severity, scan, string(refs))
				}
				expected := "pass"
				if failed {
					expected = "fail"
				}
				if state != expected || result.Receipt.state.decision.ProjectCurrent == failed {
					t.Fatal("incorrect mutation projection", state, result.Receipt.Decision())
				}
				if e = f.pool.QueryRow(f.ctx, "SELECT to_jsonb(r)::text FROM host_rule_state r WHERE host_id=$1 AND rule_id='untouched-fixture'", f.host).Scan(&afterOther); e != nil || string(other) != string(afterOther) {
					t.Fatal("other rule changed", e)
				}
				var publications int
				if e = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM scan_terminal_receipts").Scan(&publications); e != nil || publications != 0 {
					t.Fatal("mutation invented scan publication", publications, e)
				}
			})
		}
	})
}

// @spec system-notifications
// @ac AC-26
func TestMutationAtomicFeedAndLostSignalReply(t *testing.T) {
	t.Run("system-notifications/AC-26", func(t *testing.T) {
		f, _, _, claim, frozen := mutationTerminalFixture(t, true)
		result, e := f.store.Finalize(f.ctx, claim, frozen)
		if e != nil {
			t.Fatal(e)
		}
		d := result.Receipt.state.decision
		if len(d.Effects.FeedIDs) != 1 || len(d.Effects.RecipientIDs) != 1 || d.QueueStatus != "failed" {
			t.Fatal("failure feed not staged atomically", d.Effects)
		}
		before := mutationTerminalSnapshot(t, f)
		replay, e := f.store.Finalize(f.ctx, claim, frozen)
		if e != nil || !replay.Replayed || string(before) != string(mutationTerminalSnapshot(t, f)) {
			t.Fatal("retry repeated effects", e)
		}
		// Commit the signal claim, then discard the local return to model a lost
		// acknowledgment. No callback was delivered, and no retry may deliver it.
		_, claimed, e := f.store.ClaimSignals(f.ctx, result.Receipt)
		if e != nil || !claimed {
			t.Fatal(claimed, e)
		}
		permit, claimed, e := f.store.ClaimSignals(f.ctx, result.Receipt)
		delivered := 0
		if e != nil || claimed || permit.Consume(func(Signal) { delivered++ }) || delivered != 0 {
			t.Fatal("lost signal claim replayed", claimed, delivered, e)
		}
	})
}

// @spec api-remediation
// @ac AC-28
func TestMutationLostTerminalCommitReply(t *testing.T) {
	t.Run("api-remediation/AC-28", func(t *testing.T) {
		f, _, _, claim, frozen := mutationTerminalFixture(t, true)
		calls := 0
		e := claim.state.budget.Record(func(ctx context.Context) error {
			result, e := recordFrozen(ctx, claim, frozen, f.store.Lookup, func(ctx context.Context, c Claim, input FrozenTerminal) (FinalizeResult, error) {
				calls++
				result, e := f.store.Finalize(ctx, c, input)
				if e != nil {
					return result, e
				}
				return FinalizeResult{}, ErrRecordingUnknown
			})
			if e == nil && !result.Replayed {
				t.Fatal("lost reply did not resolve exact receipt")
			}
			return e
		})
		if e != nil || calls != 1 {
			t.Fatal("terminal writer replayed after committed reply loss", calls, e)
		}
		var journals, receipts int
		if e = f.pool.QueryRow(f.ctx, "SELECT (SELECT count(*) FROM remediation_transactions),(SELECT count(*) FROM mutation_receipts)").Scan(&journals, &receipts); e != nil || journals != 2 || receipts != 1 {
			t.Fatal(journals, receipts, e)
		}
	})
}
