//go:build openwatch_adapter_fixture

package acceptance

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

type writerBarrier struct {
	t   *testing.T
	f   cp.SudoTransportFixture
	tx  pgx.Tx
	pid int32
}

func newWriterBarrier(t *testing.T, f cp.SudoTransportFixture, table, timing, condition string) *writerBarrier {
	t.Helper()
	return newWriterNamedBarrier(t, f, table, timing, condition, "zz_writer_pause")
}
func newWriterNamedBarrier(t *testing.T, f cp.SudoTransportFixture, table, timing, condition, name string) *writerBarrier {
	t.Helper()
	ctx := writerCtx(t)
	writerExec(t, f.Pool, `CREATE FUNCTION writer_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF `+condition+` THEN PERFORM pg_advisory_xact_lock(17631,91); END IF; RETURN NEW; END $$; CREATE TRIGGER `+pgx.Identifier{name}.Sanitize()+` `+timing+` INSERT OR UPDATE ON `+pgx.Identifier{table}.Sanitize()+` FOR EACH ROW EXECUTE FUNCTION writer_pause()`)
	tx, err := f.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(17631,91)`); err != nil {
		t.Fatal(err)
	}
	var pid int32
	if err := tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return &writerBarrier{t, f, tx, pid}
}
func (b *writerBarrier) release() {
	b.t.Helper()
	if err := b.tx.Rollback(context.Background()); err != nil {
		b.t.Fatal(err)
	}
}
func (b *writerBarrier) wait(ctx context.Context, blocker int32, done <-chan error) int32 {
	b.t.Helper()
	for {
		var pid int32
		err := b.f.Pool.QueryRow(ctx, `SELECT l.pid FROM pg_locks l WHERE NOT l.granted AND $1=ANY(pg_blocking_pids(l.pid)) ORDER BY l.pid LIMIT 1`, blocker).Scan(&pid)
		if err == nil {
			return pid
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			b.t.Fatal(err)
		}
		select {
		case err := <-done:
			b.t.Fatalf("operation skipped required lock barrier: %v", err)
		case <-ctx.Done():
			b.t.Fatal("lock waiter not observed", ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
}
func writerSourceTable(kind string) string {
	switch kind {
	case "hint":
		return "host_connection_profile"
	case "discovery":
		return "host_system_info"
	default:
		return "host_intelligence_state"
	}
}
func writerAdmission(t *testing.T, w *actualWriter, ref cp.SudoProfileReference, entry string) (func(context.Context) error, *cp.Submission) {
	t.Helper()
	sub := new(cp.Submission)
	if entry != "reserve" {
		var err error
		*sub, err = w.f.Store.Reserve(writerCtx(t), writerRequest(w.f, ref))
		if err != nil {
			t.Fatal("held admission fixture", err)
		}
	}
	return func(ctx context.Context) error {
		if entry == "reserve" {
			var err error
			*sub, err = w.f.Store.Reserve(ctx, writerRequest(w.f, ref))
			return err
		}
		return w.f.Store.Fence(ctx, sub.ID, cp.FenceStage(entry), w.f.Authentication)
	}, sub
}
func writerWantNoProtectionAdmission(t *testing.T, w *actualWriter, before map[string][32]byte) {
	t.Helper()
	after := writerSnapshot(t, w.f)
	for table, hash := range before {
		if strings.HasPrefix(table, "credprotect_") && table != "credprotect_sudo_host_policy" && table != "credprotect_sudo_policy_events" && after[table] != hash {
			t.Errorf("refused admission changed %s", table)
		}
	}
}

// @spec system-credential-protection
// @ac AC-94
func TestRealWriterAdmissionOrders(t *testing.T) {
	t.Run("system-credential-protection/AC-94", func(t *testing.T) {
		for _, kind := range []string{"hint", "collector", "discovery", "scheduler"} {
			for _, existing := range []bool{false, true} {
				for _, entry := range []string{"reserve", string(cp.FenceSudoLaunch), string(cp.FenceSudoPrompt)} {
					for _, first := range []string{"writer", "admission"} {
						t.Run(fmt.Sprintf("%s/existing-%t/%s/%s-first", kind, existing, entry, first), func(t *testing.T) {
							w := newActualWriter(t, kind)
							ctx := writerCtx(t)
							if existing {
								w.prepare("1")
								if err := w.run(ctx); err != nil {
									t.Fatal(err)
								}
							}
							w.prepare("2")
							ref := w.f.Issue(writerDescriptor(w.f))
							admit, sub := writerAdmission(t, w, ref, entry)
							before := writerSnapshot(t, w.f)
							table, timing, condition := writerSourceTable(kind), "AFTER", "true"
							if first == "admission" {
								table = "credprotect_submissions"
								if entry == "reserve" {
									timing = "AFTER"
								} else {
									timing = "BEFORE"
								}
								condition = "NEW.stage='sudo'"
							}
							barrier := newWriterBarrier(t, w.f, table, timing, condition)
							wd, rd := make(chan error, 1), make(chan error, 1)
							if first == "writer" {
								go func() { wd <- w.run(ctx) }()
								pid := barrier.wait(ctx, barrier.pid, wd)
								go func() { rd <- admit(ctx) }()
								barrier.waitGuard(ctx, pid, rd)
							} else {
								go func() { rd <- admit(ctx) }()
								pid := barrier.wait(ctx, barrier.pid, rd)
								go func() { wd <- w.run(ctx) }()
								barrier.waitGuard(ctx, pid, wd)
							}
							barrier.release()
							we, re := writerReceive(t, ctx, wd), writerReceive(t, ctx, rd)
							if we != nil {
								t.Fatal("ordered real writer failed", we)
							}
							writerRequireNoReplay(t, w)
							writerProjection(t, w.f)
							if first == "writer" && kind != "scheduler" {
								if !errors.Is(re, cp.ErrSudoProfileStale) {
									t.Fatalf("writer-first stale admission accepted: %v", re)
								}
								if entry == "reserve" && sub.ID != uuid.Nil {
									t.Fatal("refused Reserve returned usable submission")
								}
								writerWantNoProtectionAdmission(t, w, before)
							} else {
								if re != nil || sub.ID == uuid.Nil {
									t.Fatal("admission-before-change or cadence control failed", re)
								}
								// Drop only the test barrier before checking the later refusal/control.
								writerExec(t, w.pool, `DROP TRIGGER zz_writer_pause ON `+pgx.Identifier{table}.Sanitize())
								later := writerSnapshot(t, w.f)
								for _, stage := range []cp.FenceStage{cp.FenceSudoLaunch, cp.FenceSudoPrompt} {
									err := w.f.Store.Fence(ctx, sub.ID, stage, w.f.Authentication)
									if kind == "scheduler" {
										if err != nil {
											t.Fatal("cadence-only writer invalidated admission", err)
										}
									} else if !errors.Is(err, cp.ErrSudoProfileStale) {
										t.Fatalf("changed writer left old fence usable: %v", err)
									}
								}
								if kind != "scheduler" {
									writerWantSnapshot(t, w.f, later)
								}
							}
						})
					}
				}
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-94
func TestRealWriterAdmissionCancellation(t *testing.T) {
	t.Run("system-credential-protection/AC-94", func(t *testing.T) {
		for _, kind := range []string{"hint", "collector", "discovery", "scheduler"} {
			for _, first := range []string{"writer", "admission"} {
				t.Run(kind+"/"+first+"-first", func(t *testing.T) {
					w := newActualWriter(t, kind)
					ctx := writerCtx(t)
					w.prepare("2")
					ref := w.f.Issue(writerDescriptor(w.f))
					admit, sub := writerAdmission(t, w, ref, "reserve")
					table := writerSourceTable(kind)
					if first == "admission" {
						table = "credprotect_submissions"
					}
					barrier := newWriterBarrier(t, w.f, table, "AFTER", "true")
					wd, rd := make(chan error, 1), make(chan error, 1)
					wc, wcancel := context.WithCancel(ctx)
					defer wcancel()
					rc, rcancel := context.WithCancel(ctx)
					defer rcancel()
					before := writerSnapshot(t, w.f)
					if first == "writer" {
						go func() { wd <- w.run(wc) }()
						pid := barrier.wait(ctx, barrier.pid, wd)
						go func() { rd <- admit(rc) }()
						barrier.waitGuard(ctx, pid, rd)
						rcancel()
						if err := writerReceive(t, ctx, rd); err == nil || sub.ID != uuid.Nil {
							t.Fatal("cancelled admission returned usable result", err)
						}
						writerWantSnapshot(t, w.f, before)
						barrier.release()
						if err := writerReceive(t, ctx, wd); err != nil {
							t.Fatal("writer control after cancelled reader", err)
						}
					} else {
						go func() { rd <- admit(rc) }()
						pid := barrier.wait(ctx, barrier.pid, rd)
						go func() { wd <- w.run(wc) }()
						barrier.waitGuard(ctx, pid, wd)
						wcancel()
						if err := writerReceive(t, ctx, wd); err == nil {
							t.Fatal("cancelled writer committed")
						}
						// Capture never reached the network. The local refusal may
						// finalize its queue lease, but all remote/protection state stays.
						if kind == "discovery" {
							delete(before, "job_queue")
							var failed bool
							if err := w.pool.QueryRow(ctx, `SELECT status='failed' FROM job_queue WHERE id=$1`, w.lease.JobID).Scan(&failed); err != nil || !failed {
								t.Fatal("local capture refusal retained lease", err)
							}
						}
						writerWantSnapshot(t, w.f, before)
						barrier.release()
						if err := writerReceive(t, ctx, rd); err != nil || sub.ID == uuid.Nil {
							t.Fatal("reader control after cancelled writer", err)
						}
					}
					if first == "admission" && (kind == "collector" || kind == "discovery") {
						if w.probe.dials.Load() != 0 || w.probe.passwords.Load() != 0 {
							t.Fatal("canceled origin capture reached network")
						}
					} else {
						writerRequireNoReplay(t, w)
					}
					writerProjection(t, w.f)
				})
			}
		}
	})
}

func (b *writerBarrier) waitGuard(ctx context.Context, blocker int32, done <-chan error) int32 {
	b.t.Helper()
	pid := b.wait(ctx, blocker, done)
	var guard bool
	if err := b.f.Pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_locks WHERE pid=$1 AND NOT granted AND locktype='advisory' AND classid=1464882000::oid AND objsubid=2)`, pid).Scan(&guard); err != nil || !guard {
		b.t.Fatal("operation waited at wrong lock rank instead of policy guard", err)
	}
	return pid
}
