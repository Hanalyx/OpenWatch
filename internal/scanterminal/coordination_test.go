package scanterminal

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/scheduler"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type terminalQueryKey struct{}
type terminalBarrier struct {
	needle           string
	reached, release chan struct{}
	started          chan uint32
	once             sync.Once
}

func (b *terminalBarrier) TraceQueryStart(ctx context.Context, c *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	match := strings.Contains(d.SQL, b.needle) && strings.Contains(d.SQL, "FOR UPDATE")
	if match && b.started != nil {
		select {
		case b.started <- c.PgConn().PID():
		default:
		}
	}
	return context.WithValue(ctx, terminalQueryKey{}, match)
}
func (b *terminalBarrier) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	if match, _ := ctx.Value(terminalQueryKey{}).(bool); match && d.Err == nil && b.reached != nil {
		b.once.Do(func() {
			close(b.reached)
			select {
			case <-b.release:
			case <-ctx.Done():
			}
		})
	}
}
func tracedPool(t *testing.T, p *pgxpool.Pool, b *terminalBarrier) *pgxpool.Pool {
	t.Helper()
	cfg := p.Config()
	cfg.ConnConfig.Tracer = b
	q, e := pgxpool.NewWithConfig(context.Background(), cfg)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(q.Close)
	return q
}
func awaitBarrier(t *testing.T, ctx context.Context, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-ctx.Done():
		t.Fatal("barrier not reached; timeout is not evidence")
	}
}

// @spec system-scheduler
// @ac AC-25
func TestDispatchActualFinalizeCoordination(t *testing.T) {
	t.Run("system-scheduler/AC-25", func(t *testing.T) {
		for _, terminalFirst := range []bool{true, false} {
			t.Run(map[bool]string{true: "terminal-first", false: "dispatch-first"}[terminalFirst], func(t *testing.T) {
				s, p, j, base := fixture(t)
				c, f := completedFixture(t, s, j, base)
				ctx, cancel := context.WithTimeout(base, 10*time.Second)
				defer cancel()
				if _, e := p.Exec(ctx, `INSERT INTO host_compliance_schedule(host_id,compliance_state,current_interval_minutes,next_scheduled_scan) VALUES($1,'compliant',5,now()-interval '1 hour')`, c.HostID()); e != nil {
					t.Fatal(e)
				}
				gate := &terminalBarrier{reached: make(chan struct{}), release: make(chan struct{})}
				var once sync.Once
				release := func() { once.Do(func() { close(gate.release) }) }
				defer release()
				dispatchPool := p
				observed := &terminalBarrier{needle: "SELECT hostname,host(ip_address)", started: make(chan uint32, 1)}
				if terminalFirst {
					gate.needle = "SELECT hostname,host(ip_address)"
					s.state.deps.Pool = tracedPool(t, p, gate)
				} else {
					gate.needle = "SELECT id FROM hosts"
					dispatchPool = tracedPool(t, p, gate)
					s.state.deps.Pool = tracedPool(t, p, observed)
				}
				svc := scheduler.NewService(dispatchPool, scheduler.LoadIntervals(scheduler.PolicyTiers{Version: "test-v1"}), s.state.deps.QueueKey, func(context.Context, audit.Code, audit.Event) {})
				terminalDone := make(chan error, 1)
				type dispatched struct {
					n int
					e error
				}
				dispatchDone := make(chan dispatched, 1)
				runTerminal := func() { _, e := s.Finalize(ctx, c, f); terminalDone <- e }
				runDispatch := func() { n, e := svc.Dispatch(ctx); dispatchDone <- dispatched{n, e} }
				if terminalFirst {
					go runTerminal()
					awaitBarrier(t, ctx, gate.reached)
					go runDispatch()
					select {
					case d := <-dispatchDone:
						if d.e != nil || d.n != 0 {
							t.Fatal("dispatch did not skip terminal-held parent", d)
						}
					case <-ctx.Done():
						t.Fatal("dispatch waited on terminal parent")
					}
					if _, e := p.Exec(ctx, `SELECT host_id FROM host_compliance_schedule WHERE host_id=$1 FOR UPDATE NOWAIT`, c.HostID()); e != nil {
						t.Fatal("dispatch held schedule behind terminal", e)
					}
					release()
				} else {
					go runDispatch()
					awaitBarrier(t, ctx, gate.reached)
					go runTerminal()
					var pid uint32
					select {
					case pid = <-observed.started:
					case <-ctx.Done():
						t.Fatal("terminal did not reach parent")
					}
					for {
						var blocked bool
						if e := p.QueryRow(ctx, `SELECT cardinality(pg_blocking_pids($1))>0`, pid).Scan(&blocked); e != nil {
							t.Fatal(e)
						}
						if blocked {
							break
						}
						select {
						case <-ctx.Done():
							t.Fatal("terminal never waited on dispatch parent")
						case <-time.After(time.Millisecond):
						}
					}
					_, e := p.Exec(ctx, `SELECT id FROM job_queue WHERE id=$1 FOR UPDATE NOWAIT`, j.ID)
					var pe *pgconn.PgError
					if !errors.As(e, &pe) || pe.Code != "55P03" {
						t.Fatal("terminal did not own queue prefix", e)
					}
					release()
					select {
					case d := <-dispatchDone:
						if d.e != nil || d.n != 1 {
							t.Fatal("dispatch failed while terminal waited", d)
						}
					case <-ctx.Done():
						t.Fatal("dispatch did not complete")
					}
				}
				select {
				case e := <-terminalDone:
					if e != nil {
						t.Fatal("terminal failed", e)
					}
				case <-ctx.Done():
					t.Fatal("terminal did not complete")
				}
			})
		}
	})
}

// @spec system-transaction-log-writer
// @ac AC-17
func TestTerminalOneSuppliedConnection(t *testing.T) {
	t.Run("system-transaction-log-writer/AC-17", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		cfg := p.Config()
		cfg.MaxConns = 1
		cfg.MinConns = 0
		one, e := pgxpool.NewWithConfig(ctx, cfg)
		if e != nil {
			t.Fatal(e)
		}
		defer one.Close()
		// The guard and ticket setup use the main pool. Capture and finalization use
		// the one-slot pool; every projection dependency has a nil standalone pool.
		s.state.deps.Observations = credprotect.New(one)
		c, f := completedFixture(t, s, j, ctx)
		s.state.deps.Pool = one
		bounded, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		if _, e = s.Finalize(bounded, c, f); e != nil {
			t.Fatal("terminal requested another connection", e)
		}
	})
}
