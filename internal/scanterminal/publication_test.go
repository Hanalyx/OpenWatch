package scanterminal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/google/uuid"
)

// completedFixture exercises the transaction with a real retained origin. The
// private freezing seam receives the same value shape as joined ReadOperation.
// Real transport and production entry tests remain separate required evidence.
func completedFixture(t *testing.T, s *Store, j *queue.Job, ctx context.Context) (ScanClaim, FrozenTerminal) {
	t.Helper()
	in := completedInputs(t, s, j, ctx)
	c, d, result := in.claim, in.diagnostic, in.result
	f, e := freezeFinished(c, in.ticket, in.origin, d, result, nil)
	if e != nil {
		t.Fatal(e)
	}
	// Mutating caller-owned bytes after freezing must not alter stored evidence.
	result.Outcomes[0].Evidence[0] = '!'
	result.Outcomes[0].FrameworkRefs["test-framework"][0] = "changed"
	return c, f
}

// terminalInputs is what completedFixture freezes, before freezing.
type terminalInputs struct {
	claim      ScanClaim
	ticket     ScanTicket
	origin     credprotect.ObservationOrigin
	diagnostic kensa.ReadDiagnostics
	result     *kensa.Result
}

// completedInputs claims, guards and tickets the job and captures a real
// retained origin, returning the values a complete freeze takes.
func completedInputs(t *testing.T, s *Store, j *queue.Job, ctx context.Context) terminalInputs {
	t.Helper()
	p := s.state.deps.Pool
	var owner uuid.UUID
	if e := p.QueryRow(ctx, `SELECT created_by FROM hosts WHERE id=($1::jsonb->>'host_id')::uuid`, j.Payload).Scan(&owner); e != nil {
		t.Fatal(e)
	}
	var host uuid.UUID
	if e := p.QueryRow(ctx, `SELECT ($1::jsonb->>'host_id')::uuid`, j.Payload).Scan(&host); e != nil {
		t.Fatal(e)
	}
	id := uuid.New()
	if _, e := p.Exec(ctx, `INSERT INTO credentials(id,scope,scope_id,name,auth_method,username,encrypted_password,created_by) VALUES($1,'host',$2,'terminal','password','operator',$3,$4)`, id, host, []byte("test-ciphertext"), owner); e != nil {
		t.Fatal(e)
	}
	s.state.deps.Schedule.Reload(scheduler.LoadIntervals(scheduler.PolicyTiers{Version: "test-v1"}), 1, false)
	v, e := s.VerifyJob(j)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.BindClaim(ctx, j, v)
	if e != nil {
		t.Fatal(e)
	}
	g, e := s.AcquireGuard(ctx, c)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	tk, e := s.IssueTicket(ctx, g, c)
	if e != nil {
		t.Fatal(e)
	}
	origin, e := s.state.deps.Observations.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: host, Consumer: credprotect.ObservationKensaScan})
	if e != nil {
		t.Fatal(e)
	}
	start := time.Now().UTC()
	b := credprotect.ReadBounds{Start: start, Admission: start.Add(30 * time.Second), Work: start.Add(50 * time.Second), End: start.Add(time.Minute)}
	d := kensa.ReadDiagnostics{EngineStartedAt: &start, Version: 1, RequestID: j.ID, HostID: host, Origin: origin.Provenance(), Bounds: b, CompletedAt: start.Add(time.Millisecond), Rules: 1, CorpusVariant: "test-corpus"}
	result := &kensa.Result{HostID: host, StartedAt: start, CompletedAt: d.CompletedAt, PolicyVersion: c.PolicyVersion(), Outcomes: []kensa.RuleOutcome{{RuleID: "terminal-rule", Status: kensa.StatusPass, Severity: "high", Evidence: []byte(`{ "observed": true }`), FrameworkRefs: map[string][]string{"test-framework": {"C1"}}}}}
	return terminalInputs{claim: c, ticket: tk, origin: origin, diagnostic: d, result: result}
}

// @spec system-transaction-log-writer
// @ac AC-17
func TestTerminalCompleteAtomic(t *testing.T) {
	t.Run("system-transaction-log-writer/AC-17", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, f := completedFixture(t, s, j, ctx)
		r, e := s.Finalize(ctx, c, f)
		if e != nil || r.Receipt.Decision() != DispositionCompleted {
			t.Fatal("complete", r, e)
		}
		if _, e = s.Finalize(ctx, c, f); e != nil {
			t.Fatal("replay", e)
		}
		var status, selection string
		var selected uuid.UUID
		var history, current, checks, changes int
		if e = p.QueryRow(ctx, `SELECT r.status,c.scan_id,c.selection_state,(SELECT count(*) FROM scan_results WHERE scan_id=$1),(SELECT count(*) FROM host_rule_state_current WHERE host_id=$2),(SELECT check_count FROM host_rule_state WHERE host_id=$2),(SELECT count(*) FROM transactions WHERE scan_id=$1) FROM scan_runs r CROSS JOIN LATERAL corpus_current_scan($2) c WHERE r.id=$1`, j.ID, c.HostID()).Scan(&status, &selected, &selection, &history, &current, &checks, &changes); e != nil {
			t.Fatal(e)
		}
		if status != "completed" || selected != j.ID || selection != "protected" || history != 1 || current != 1 || checks != 1 || changes != 1 {
			t.Fatal("incomplete bundle", status, selection, history, current, checks, changes)
		}
		var raw []byte
		if e = p.QueryRow(ctx, `SELECT request_bytes FROM scan_terminal_receipts WHERE scan_id=$1`, j.ID).Scan(&raw); e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(raw, f.state.raw) || sha256.Sum256(raw) != f.state.digest {
			t.Fatal("request identity changed")
		}
		if !json.Valid(f.state.diagnostic) {
			t.Fatal("invalid diagnostics")
		}
	})
}

// @spec system-credential-protection
// @ac AC-111
func TestTerminalChangedAccountRefuses(t *testing.T) {
	t.Run("system-credential-protection/AC-111", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, f := completedFixture(t, s, j, ctx)
		if _, e := p.Exec(ctx, `UPDATE hosts SET hostname=hostname||'-changed' WHERE id=$1`, c.HostID()); e != nil {
			t.Fatal(e)
		}
		r, e := s.Finalize(ctx, c, f)
		if e != nil || r.Receipt.Decision() != DispositionRefused {
			t.Fatal("stale origin published", r, e)
		}
		var n int
		if e = p.QueryRow(ctx, `SELECT (SELECT count(*) FROM scan_results)+(SELECT count(*) FROM host_rule_state)+(SELECT count(*) FROM host_compliance_schedule)+(SELECT count(*) FROM host_backoff_state)`).Scan(&n); e != nil || n != 0 {
			t.Fatal("stale effects", n, e)
		}
	})
}

// @spec system-scan-results-store
// @ac AC-09
func TestTerminalPublicationWriterFailures(t *testing.T) {
	t.Run("system-scan-results-store/AC-09", func(t *testing.T) {
		for _, table := range []string{"scan_evidence", "scan_results", "transactions", "host_rule_state", "host_compliance_schedule", "audit_events", "scan_terminal_receipts", "scan_runs", "job_queue", "scan_read_heads"} {
			for _, silent := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/silent-%t", table, silent), func(t *testing.T) {
					s, p, j, ctx := fixture(t)
					c, f := completedFixture(t, s, j, ctx)
					action := "RAISE EXCEPTION 'terminal writer fault';"
					if silent {
						action = "RETURN NULL;"
					}
					if _, e := p.Exec(ctx, `CREATE FUNCTION fault_writer() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN `+action+` END $$; CREATE TRIGGER fault_writer BEFORE INSERT OR UPDATE ON `+table+` FOR EACH ROW EXECUTE FUNCTION fault_writer()`); e != nil {
						t.Fatal(e)
					}
					if _, e := s.Finalize(ctx, c, f); e == nil {
						t.Fatal("silent or failing writer committed an incomplete bundle")
					}
					var n int
					if e := p.QueryRow(ctx, `SELECT (SELECT count(*) FROM scan_results)+(SELECT count(*) FROM host_rule_state)+(SELECT count(*) FROM transactions)+(SELECT count(*) FROM host_compliance_schedule)+(SELECT count(*) FROM scan_terminal_receipts)+(SELECT count(*) FROM audit_events WHERE action IN ('scan.completed','finding.persisted','scheduler.schedule.updated','compliance.drift'))`).Scan(&n); e != nil || n != 0 {
						t.Fatal("partial data", n, e)
					}
					var state string
					if e := p.QueryRow(ctx, `SELECT status FROM job_queue WHERE id=$1`, j.ID).Scan(&state); e != nil || state != "processing" {
						t.Fatal("queue changed", state, e)
					}
					if _, e := p.Exec(ctx, `DROP TRIGGER fault_writer ON `+table); e != nil {
						t.Fatal(e)
					}
					if _, e := s.Finalize(ctx, c, f); e != nil {
						t.Fatal("restored publication", e)
					}
				})
			}
		}
	})
}

// @spec system-scan-runs
// @ac AC-11
func TestTerminalMissingRunAndEmptyResult(t *testing.T) {
	t.Run("system-scan-runs/AC-11", func(t *testing.T) {
		for _, empty := range []bool{false, true} {
			t.Run(fmt.Sprint(empty), func(t *testing.T) {
				s, p, j, ctx := fixtureWithoutRun(t)
				c, f := completedFixture(t, s, j, ctx)
				if empty {
					d := kensa.ReadDiagnostics{}
					if e := json.Unmarshal(f.state.diagnostic, &d); e != nil {
						t.Fatal(e)
					}
					d.Rules = 0
					result := *f.state.result
					result.Outcomes = nil
					var e error
					f, e = freezeFinished(c, ScanTicket{state: f.state.ticket}, f.state.origin, d, &result, nil)
					if e != nil {
						t.Fatal(e)
					}
				}
				if _, e := p.Exec(ctx, `CREATE FUNCTION fault_receipt() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'missing run rollback'; END $$; CREATE TRIGGER fault_receipt BEFORE INSERT ON scan_terminal_receipts FOR EACH ROW EXECUTE FUNCTION fault_receipt()`); e != nil {
					t.Fatal(e)
				}
				if _, e := s.Finalize(ctx, c, f); e == nil {
					t.Fatal("late fault not reached")
				}
				var n int
				if e := p.QueryRow(ctx, `SELECT count(*) FROM scan_runs WHERE id=$1`, j.ID).Scan(&n); e != nil || n != 0 {
					t.Fatal("missing run inserted outside terminal transaction", n, e)
				}
				if _, e := p.Exec(ctx, `DROP TRIGGER fault_receipt ON scan_terminal_receipts`); e != nil {
					t.Fatal(e)
				}
				r, e := s.Finalize(ctx, c, f)
				if e != nil || r.Receipt.Decision() != DispositionCompleted {
					t.Fatal("missing-run result", e)
				}
				if e = p.QueryRow(ctx, `SELECT count(*) FROM scan_results WHERE scan_id=$1`, j.ID).Scan(&n); e != nil || n != map[bool]int{true: 0, false: 1}[empty] {
					t.Fatal("history cardinality", n, e)
				}
				if _, e = s.Finalize(ctx, c, f); e != nil {
					t.Fatal("empty replay", e)
				}
			})
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestTerminalHostFailureBackoff(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, f := completedFixture(t, s, j, ctx)
		var d kensa.ReadDiagnostics
		if e := json.Unmarshal(f.state.diagnostic, &d); e != nil {
			t.Fatal(e)
		}
		d.Attempts = 1
		f, e := freezeFinished(c, ScanTicket{state: f.state.ticket}, f.state.origin, d, nil, kensa.ErrKensaInternal)
		if e != nil {
			t.Fatal(e)
		}
		r, e := s.Finalize(ctx, c, f)
		if e != nil || r.Receipt.Decision() != DispositionFailed {
			t.Fatal("engine failure became refusal", r.Receipt.Decision(), e)
		}
		if _, e = s.Finalize(ctx, c, f); e != nil {
			t.Fatal(e)
		}
		var failures int
		var until time.Time
		if e = p.QueryRow(ctx, `SELECT consecutive_failures,suppress_until FROM host_backoff_state WHERE host_id=$1 AND probe_type='scan'`, c.HostID()).Scan(&failures, &until); e != nil || failures != 1 || !until.Equal(f.state.completed.Add(time.Minute).Truncate(time.Microsecond)) {
			t.Fatal("failure backoff missing or replayed", failures, until, e)
		}
		var n int
		if e = p.QueryRow(ctx, `SELECT (SELECT count(*) FROM scan_results)+(SELECT count(*) FROM host_rule_state)+(SELECT count(*) FROM host_compliance_schedule)`).Scan(&n); e != nil || n != 0 {
			t.Fatal("failed result published", n, e)
		}
	})
}

// @spec system-scheduler
// @ac AC-24
func TestTerminalPolicyFrozenBeforeWork(t *testing.T) {
	t.Run("system-scheduler/AC-24", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, f := completedFixture(t, s, j, ctx)
		s.state.deps.Schedule.Reload(scheduler.LoadIntervals(scheduler.PolicyTiers{Version: "new-policy", IntervalMins: map[scheduler.ComplianceState]int{scheduler.StateCompliant: 5}}), 1, false)
		if _, e := s.Finalize(ctx, c, f); e != nil {
			t.Fatal(e)
		}
		var next time.Time
		if e := p.QueryRow(ctx, `SELECT next_scheduled_scan FROM host_compliance_schedule WHERE host_id=$1`, c.HostID()).Scan(&next); e != nil || !next.Equal(f.state.completed.Add(48*time.Hour).Truncate(time.Microsecond)) {
			t.Fatal("reload changed frozen schedule", next, e)
		}
	})
}

func nextCompleted(t *testing.T, s *Store, c ScanClaim, prior FrozenTerminal, ctx context.Context) (ScanClaim, FrozenTerminal) {
	t.Helper()
	payload := scheduler.JobPayload{HostID: c.HostID(), PolicyVersion: c.PolicyVersion(), EnqueuedAt: time.Now().UTC()}
	tag := scheduler.Sign(s.state.deps.QueueKey, payload)
	_, e := queue.Enqueue(ctx, s.state.deps.Pool, "scan", map[string]any{"host_id": payload.HostID, "policy_version": payload.PolicyVersion, "enqueued_at": payload.EnqueuedAt.Format(time.RFC3339Nano), "hmac": hex.EncodeToString(tag[:])})
	if e != nil {
		t.Fatal(e)
	}
	j, jctx, e := queue.Dequeue(ctx, s.state.deps.Pool)
	if e != nil {
		t.Fatal(e)
	}
	v, e := s.VerifyJob(j)
	if e != nil {
		t.Fatal(e)
	}
	next, e := s.BindClaim(jctx, j, v)
	if e != nil {
		t.Fatal(e)
	}
	g, e := s.AcquireGuard(ctx, next)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	ticket, e := s.IssueTicket(ctx, g, next)
	if e != nil {
		t.Fatal(e)
	}
	origin, e := s.state.deps.Observations.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: c.HostID(), Consumer: credprotect.ObservationKensaScan})
	if e != nil {
		t.Fatal(e)
	}
	var d kensa.ReadDiagnostics
	if e = json.Unmarshal(prior.state.diagnostic, &d); e != nil {
		t.Fatal(e)
	}
	d.RequestID = j.ID
	d.Origin = origin.Provenance()
	// Reverse completion time deliberately. Publication order must use tickets.
	d.CompletedAt = d.CompletedAt.Add(-time.Hour)
	d.Bounds.Start = d.Bounds.Start.Add(-time.Hour)
	d.Bounds.Admission = d.Bounds.Admission.Add(-time.Hour)
	d.Bounds.Work = d.Bounds.Work.Add(-time.Hour)
	d.Bounds.End = d.Bounds.End.Add(-time.Hour)
	entered := d.EngineStartedAt.Add(-time.Hour)
	d.EngineStartedAt = &entered
	result := *prior.state.result
	result.StartedAt = d.CompletedAt.Add(-time.Millisecond)
	result.CompletedAt = d.CompletedAt
	result.Outcomes = append([]kensa.RuleOutcome(nil), result.Outcomes...)
	result.Outcomes[0].Status = kensa.StatusFail
	f, e := freezeFinished(next, ticket, origin, d, &result, nil)
	if e != nil {
		t.Fatal(e)
	}
	return next, f
}

// @spec system-current-corpus
// @ac AC-25
func TestTerminalSequenceOrdering(t *testing.T) {
	t.Run("system-current-corpus/AC-25", func(t *testing.T) {
		for _, newerFirst := range []bool{false, true} {
			t.Run(fmt.Sprint(newerFirst), func(t *testing.T) {
				s, p, j, ctx := fixture(t)
				c, a := completedFixture(t, s, j, ctx)
				next, b := nextCompleted(t, s, c, a, ctx)
				if newerFirst {
					if _, e := s.Finalize(ctx, next, b); e != nil {
						t.Fatal(e)
					}
					r, e := s.Finalize(ctx, c, a)
					if e != nil || r.Receipt.Decision() != DispositionSuperseded {
						t.Fatal("older attempt overwrote publication", r.Receipt.Decision(), e)
					}
				} else {
					r, e := s.Finalize(ctx, c, a)
					if e != nil || r.Receipt.Decision() != DispositionCompleted {
						t.Fatal("newer issued ticket blocked older completion", e)
					}
					if _, e = s.Finalize(ctx, next, b); e != nil {
						t.Fatal(e)
					}
				}
				var selected uuid.UUID
				var seq int
				var state string
				if e := p.QueryRow(ctx, `SELECT last_published_scan_id,published_seq,(SELECT current_status FROM host_rule_state_current WHERE host_id=$1) FROM scan_read_heads WHERE host_record_id=$1`, c.HostID()).Scan(&selected, &seq, &state); e != nil || selected != next.Lease().JobID || seq != 2 || state != "fail" {
					t.Fatal("timestamp replaced sequence", selected, seq, state, e)
				}
				old, ok, e := s.Lookup(ctx, c)
				if e != nil || !ok {
					t.Fatal(e)
				}
				if _, ok, e = s.ClaimSignals(ctx, old); e != nil || ok {
					t.Fatal("older terminal signals claimed", ok, e)
				}
			})
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestTerminalCanonicalEvidence(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, f := completedFixture(t, s, j, ctx)
		var d kensa.ReadDiagnostics
		if e := json.Unmarshal(f.state.diagnostic, &d); e != nil {
			t.Fatal(e)
		}
		same, e := freezeFinished(c, ScanTicket{state: f.state.ticket}, f.state.origin, d, f.state.result, nil)
		if e != nil || !bytes.Equal(same.state.raw, f.state.raw) {
			t.Fatal("fixed input changed receipt", e)
		}
		altered := *f.state.result
		altered.Outcomes = append([]kensa.RuleOutcome(nil), f.state.result.Outcomes...)
		altered.Outcomes[0].Evidence = []byte(`{"observed":true}`)
		different, e := freezeFinished(c, ScanTicket{state: f.state.ticket}, f.state.origin, d, &altered, nil)
		if e != nil || bytes.Equal(different.state.raw, f.state.raw) {
			t.Fatal("raw evidence identity was normalized", e)
		}
		if _, e = s.Finalize(ctx, c, f); e != nil {
			t.Fatal(e)
		}
		var hash []byte
		var refs []byte
		if e = p.QueryRow(ctx, `SELECT evidence_hash,framework_refs FROM scan_results WHERE scan_id=$1`, j.ID).Scan(&hash, &refs); e != nil {
			t.Fatal(e)
		}
		want := sha256.Sum256([]byte(`{ "observed": true }`))
		if !bytes.Equal(hash, want[:]) || !bytes.Contains(refs, []byte("C1")) || bytes.Contains(refs, []byte("changed")) {
			t.Fatal("caller mutation changed frozen evidence", hash, string(refs))
		}
		if _, e = s.Finalize(ctx, c, different); !errors.Is(e, ErrTerminalConflict) {
			t.Fatal("different evidence replayed", e)
		}
	})
}

// @spec system-notifications
// @ac AC-26
func TestTerminalRegressionProjectionRollback(t *testing.T) {
	t.Run("system-notifications/AC-26", func(t *testing.T) {
		for _, table := range []string{"notifications", "host_backoff_state"} {
			for _, silent := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/silent-%t", table, silent), func(t *testing.T) {
					s, p, j, ctx := fixture(t)
					c, first := completedFixture(t, s, j, ctx)
					if _, e := s.Finalize(ctx, c, first); e != nil {
						t.Fatal(e)
					}
					next, f := nextCompleted(t, s, c, first, ctx)
					if _, e := p.Exec(ctx, `INSERT INTO host_backoff_state(host_id,probe_type,consecutive_failures,suppress_until) VALUES($1,'scan',2,now()+interval '1 minute')`, c.HostID()); e != nil {
						t.Fatal(e)
					}
					snapshot := func() []byte {
						var b []byte
						e := p.QueryRow(ctx, `SELECT jsonb_build_array((SELECT jsonb_agg(to_jsonb(x) ORDER BY rule_id) FROM host_rule_state x),(SELECT jsonb_agg(to_jsonb(x) ORDER BY scan_id,rule_id) FROM scan_results x),(SELECT jsonb_agg(to_jsonb(x) ORDER BY id) FROM transactions x),(SELECT jsonb_agg(to_jsonb(x) ORDER BY id) FROM audit_events x),(SELECT jsonb_agg(to_jsonb(x) ORDER BY host_id) FROM host_compliance_schedule x),(SELECT jsonb_agg(to_jsonb(x) ORDER BY host_id,probe_type) FROM host_backoff_state x),(SELECT jsonb_agg(to_jsonb(x) ORDER BY id) FROM notifications x),(SELECT jsonb_agg(to_jsonb(x) ORDER BY scan_id) FROM scan_terminal_receipts x),(SELECT jsonb_agg(to_jsonb(x) ORDER BY host_record_id) FROM scan_read_heads x))`).Scan(&b)
						if e != nil {
							t.Fatal(e)
						}
						return b
					}
					before := snapshot()
					action := "RAISE EXCEPTION 'regression projection fault';"
					if silent {
						action = "RETURN NULL;"
					}
					if _, e := p.Exec(ctx, `CREATE FUNCTION fault_projection() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN `+action+` END $$; CREATE TRIGGER fault_projection BEFORE INSERT OR UPDATE ON `+table+` FOR EACH ROW EXECUTE FUNCTION fault_projection()`); e != nil {
						t.Fatal(e)
					}
					if _, e := s.Finalize(ctx, next, f); e == nil {
						t.Fatal("projection failure committed")
					}
					if after := snapshot(); !bytes.Equal(before, after) {
						t.Fatal("rollback changed prior publication")
					}
					if _, e := p.Exec(ctx, `DROP TRIGGER fault_projection ON `+table); e != nil {
						t.Fatal(e)
					}
					if _, e := s.Finalize(ctx, next, f); e != nil {
						t.Fatal("restored projection", e)
					}
					var notifications, failures int
					if e := p.QueryRow(ctx, `SELECT (SELECT count(*) FROM notifications),(SELECT consecutive_failures FROM host_backoff_state WHERE host_id=$1 AND probe_type='scan')`, c.HostID()).Scan(&notifications, &failures); e != nil || notifications != 1 || failures != 0 {
						t.Fatal("projection control", notifications, failures, e)
					}
				})
			}
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-22
func TestTerminalRefusalDominatesEngineError(t *testing.T) {
	t.Run("system-worker-subcommand/AC-22", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			cause error
		}{
			{"canceled", context.Canceled},
			{"timeout", credprotect.NewAttemptFailure(credprotect.FailureCanceled, context.DeadlineExceeded, nil)},
			{"slot_busy", credprotect.NewAttemptFailure(credprotect.FailureSlotBusy, context.DeadlineExceeded, nil)},
			{"slot_busy", credprotect.NewAttemptFailure(credprotect.FailureSlotBusy, credprotect.ErrSlotBusy, nil)},
			{"policy_refused", credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, credprotect.ErrInvalid, nil)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, p, j, ctx := fixture(t)
				c, old := completedFixture(t, s, j, ctx)
				var d kensa.ReadDiagnostics
				if e := json.Unmarshal(old.state.diagnostic, &d); e != nil {
					t.Fatal(e)
				}
				d.Attempts = 1
				f, e := freezeFinished(c, ScanTicket{state: old.state.ticket}, old.state.origin, d, old.state.result, errors.Join(kensa.ErrKensaInternal, tc.cause))
				if e != nil {
					t.Fatal(e)
				}
				r, e := s.Finalize(ctx, c, f)
				if e != nil || r.Receipt.Decision() != DispositionRefused {
					t.Fatal("local refusal became host failure", r.Receipt.Decision(), e)
				}
				var reason string
				if e = p.QueryRow(ctx, "SELECT failure_reason FROM scan_runs WHERE id=$1", j.ID).Scan(&reason); e != nil || reason != tc.name {
					t.Fatalf("terminal reason=%s want=%s err=%v", reason, tc.name, e)
				}
				var n int
				if e = p.QueryRow(ctx, `SELECT (SELECT count(*) FROM host_backoff_state)+(SELECT count(*) FROM scan_results)+(SELECT count(*) FROM host_rule_state)`).Scan(&n); e != nil || n != 0 {
					t.Fatal("refusal changed host state", n, e)
				}
			})
		}
	})
}
