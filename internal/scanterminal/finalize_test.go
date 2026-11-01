package scanterminal

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
)

func unstarted(t *testing.T, s *Store, job *queue.Job, ctx context.Context, ticket bool) (ScanClaim, FrozenTerminal) {
	t.Helper()
	v, e := s.VerifyJob(job)
	if e != nil {
		t.Fatal(e)
	}
	c, e := s.BindClaim(ctx, job, v)
	if e != nil {
		t.Fatal(e)
	}
	var tk ScanTicket
	if ticket {
		g, e := s.AcquireGuard(ctx, c)
		if e != nil {
			t.Fatal(e)
		}
		defer g.Close()
		tk, e = s.IssueTicket(ctx, g, c)
		if e != nil {
			t.Fatal(e)
		}
	}
	b, e := credprotect.NewReadBudget(ctx, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(b.Close)
	f, e := FreezeUnstarted(c, tk, b, context.Canceled)
	if e != nil {
		t.Fatal(e)
	}
	return c, f
}

// @spec system-worker-subcommand
// @ac AC-21
func TestTerminalRefusalReplay(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		for _, ticket := range []bool{false, true} {
			t.Run(map[bool]string{false: "before-ticket", true: "issued"}[ticket], func(t *testing.T) {
				s, p, j, ctx := fixture(t)
				c, f := unstarted(t, s, j, ctx, ticket)
				var wg sync.WaitGroup
				for range 4 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						r, e := s.Finalize(ctx, c, f)
						if e != nil {
							t.Error(e)
							return
						}
						if r.Receipt.Decision() != DispositionRefused {
							t.Error("wrong decision", r.Receipt.Decision())
						}
					}()
				}
				wg.Wait()
				var status, run string
				var token *uuid.UUID
				var receipts, audits, backoffs int
				if e := p.QueryRow(ctx, `SELECT q.status,q.lease_token,r.status,(SELECT count(*) FROM scan_terminal_receipts),(SELECT count(*) FROM audit_events WHERE action='scan.failed'),(SELECT count(*) FROM host_backoff_state) FROM job_queue q JOIN scan_runs r ON r.id=q.id WHERE q.id=$1`, j.ID).Scan(&status, &token, &run, &receipts, &audits, &backoffs); e != nil {
					t.Fatal(e)
				}
				if status != "failed" || token != nil || run != "failed" || receipts != 1 || audits != 1 || backoffs != 0 {
					t.Fatalf("bundle %s %v %s receipts=%d audit=%d backoff=%d", status, token, run, receipts, audits, backoffs)
				}
				r, ok, e := s.Lookup(ctx, c)
				if e != nil || !ok || r.Decision() != DispositionRefused {
					t.Fatal("lookup", ok, e)
				}
				if _, e = p.Exec(ctx, `UPDATE job_queue SET status='processing',lease_token=$2 WHERE id=$1`, j.ID, uuid.New()); e != nil {
					t.Fatal(e)
				}
				if _, e = s.Finalize(ctx, c, f); !errors.Is(e, queue.ErrLeaseLost) {
					t.Fatal("obsolete replay", e)
				}
			})
		}
	})
}

// @spec system-audit-emission
// @ac AC-26
func TestTerminalFailureRollback(t *testing.T) {
	t.Run("system-audit-emission/AC-26", func(t *testing.T) {
		for _, table := range []string{"audit_events", "scan_terminal_receipts", "scan_runs", "job_queue"} {
			t.Run(table, func(t *testing.T) {
				s, p, j, ctx := fixture(t)
				c, f := unstarted(t, s, j, ctx, true)
				// Table names are a closed test-owned set, never external input.
				if _, e := p.Exec(ctx, `CREATE FUNCTION reject_terminal() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'terminal fault'; END $$; CREATE TRIGGER terminal_fault BEFORE INSERT OR UPDATE ON `+table+` FOR EACH ROW EXECUTE FUNCTION reject_terminal()`); e != nil {
					t.Fatal(e)
				}
				if _, e := s.Finalize(ctx, c, f); e == nil {
					t.Fatal("fault did not fail")
				}
				var status, run string
				var token *uuid.UUID
				var receipts, audits, terminal int
				if e := p.QueryRow(ctx, `SELECT q.status,q.lease_token,r.status,(SELECT count(*) FROM scan_terminal_receipts),(SELECT count(*) FROM audit_events),(SELECT terminal_seq FROM scan_read_heads WHERE host_record_id=$2) FROM job_queue q JOIN scan_runs r ON r.id=q.id WHERE q.id=$1`, j.ID, c.HostID()).Scan(&status, &token, &run, &receipts, &audits, &terminal); e != nil {
					t.Fatal(e)
				}
				if status != "processing" || token == nil || *token != j.LeaseToken || run != "queued" || receipts != 0 || audits != 0 || terminal != 0 {
					t.Fatal("partial terminal commit", status, token, run, receipts, audits, terminal)
				}
				if _, e := p.Exec(ctx, `DROP TRIGGER terminal_fault ON `+table); e != nil {
					t.Fatal(e)
				}
				if _, e := s.Finalize(ctx, c, f); e != nil {
					t.Fatal("restored retry", e)
				}
			})
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-21
func TestTerminalConflictAndSignals(t *testing.T) {
	t.Run("system-worker-subcommand/AC-21", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, f := unstarted(t, s, j, ctx, true)
		r, e := s.Finalize(ctx, c, f)
		if e != nil {
			t.Fatal(e)
		}
		b, e := credprotect.NewReadBudget(ctx, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer b.Close()
		different, e := FreezeUnstarted(c, ScanTicket{state: f.state.ticket}, b, context.Canceled)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.Finalize(ctx, c, different); !errors.Is(e, ErrTerminalConflict) {
			t.Fatal("different request replayed", e)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		claimed, dispatched := 0, 0
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				permit, ok, e := s.ClaimSignals(ctx, r.Receipt)
				if e != nil {
					t.Error(e)
					return
				}
				if ok {
					mu.Lock()
					claimed++
					mu.Unlock()
					for range 2 {
						permit.Consume(func(Signal) { mu.Lock(); dispatched++; mu.Unlock() })
					}
				}
			}()
		}
		wg.Wait()
		if claimed != 1 || dispatched != 1 {
			t.Fatal("signal replayed", claimed, dispatched)
		}
		var count int
		if e = p.QueryRow(ctx, `SELECT count(*) FROM scan_terminal_receipts WHERE signal_claimed_at IS NOT NULL`).Scan(&count); e != nil || count != 1 {
			t.Fatal("claim not durable", count, e)
		}
	})
}
