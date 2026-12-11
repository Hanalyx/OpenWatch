//go:build openwatch_adapter_fixture

// @spec system-credential-protection

package credprotect

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/retention"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type untransmittableProof struct {
	tracking string
	deadline time.Time
	at       time.Time
}

func (f *fixture) untransmittableProof(id uuid.UUID) untransmittableProof {
	f.t.Helper()
	var p untransmittableProof
	if err := f.pool.QueryRow(context.Background(), `SELECT fence_tracking, deadline, proved_at
		FROM credprotect_untransmittable_proofs WHERE submission_id = $1`, id).Scan(&p.tracking, &p.deadline, &p.at); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// releaseSnapshot includes all outcome, proof and protection evidence, so a
// no-op or failed transaction cannot silently replace a timestamp or reason.
func (f *fixture) releaseSnapshot() map[string]string {
	f.t.Helper()
	out := map[string]string{}
	for _, table := range []string{"credprotect_submissions", "credprotect_restrictions",
		"credprotect_recoveries", "credprotect_verification_requests", "credprotect_verified_secrets",
		"credprotect_untransmittable_proofs", "credprotect_owner_registrations", "credprotect_termination_proofs"} {
		var rows string
		if err := f.pool.QueryRow(context.Background(), `SELECT COALESCE(jsonb_agg(to_jsonb(x)
			ORDER BY to_jsonb(x)::text), '[]')::text FROM `+table+` x`).Scan(&rows); err != nil {
			f.t.Fatal(err)
		}
		out[table] = rows
	}
	return out
}

func (f *fixture) wantReleaseSnapshot(want map[string]string) {
	f.t.Helper()
	if got := f.releaseSnapshot(); !reflect.DeepEqual(got, want) {
		for table, rows := range want {
			if rows != got[table] {
				f.t.Errorf("%s changed: before=%s after=%s", table, rows, got[table])
			}
		}
	}
}

func (f *fixture) releaseUntransmittable(id uuid.UUID) Result {
	f.t.Helper()
	res, err := f.store.ReleaseIfUntransmittable(context.Background(), id)
	if err != nil {
		f.t.Fatal(err)
	}
	return res
}

// @ac AC-38
func TestUntransmittable_AtomicExpiry(t *testing.T) {
	t.Run("system-credential-protection/AC-38", func(t *testing.T) {
		for _, expired := range []bool{false, true} {
			t.Run(fmt.Sprintf("prior expiry %v", expired), func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.reserve(c, h, pw(1), KindVerification)
				f.clock.Advance(6 * time.Minute)
				var old map[string]string
				var oldOutcomeAt string
				if expired {
					if n, err := f.store.Expire(context.Background()); err != nil || n != 1 {
						t.Fatalf("expiry: %d %v", n, err)
					}
					old = f.releaseSnapshot()
					oldOutcomeAt = str(f.submissionField(sub.ID, "outcome_at"))
					f.clock.Advance(time.Minute)
				}
				res := f.releaseUntransmittable(sub.ID)
				if !res.Released || (!expired && len(res.Blocks) != 1) || (expired && len(res.Blocks) != 0) {
					t.Fatalf("release: %+v", res)
				}
				for field, want := range map[string]string{"outcome": "unknown", "outcome_by": "expiry",
					"ended_reason": PrerequisiteUntransmittable} {
					if got := str(f.submissionField(sub.ID, field)); got != want {
						t.Fatalf("%s=%s, want %s", field, got, want)
					}
				}
				if f.slotHeld(sub.ID) || f.allowanceRows(sub.ID) != 0 || f.status(c, h, pw(1)).O != 0 {
					t.Fatal("slot, allowance or override count is wrong")
				}
				for _, kind := range []string{"block", "cooldown"} {
					if f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id = $1 AND kind = $2`, sub.ID, kind) != 1 {
						t.Fatalf("expected one %s", kind)
					}
				}
				p := f.untransmittableProof(sub.ID)
				if p.tracking != "unpassed" || !p.deadline.Equal(sub.Deadline) || !p.at.Equal(f.clock.Now()) {
					t.Fatalf("proof: %+v", p)
				}
				if expired {
					if str(f.submissionField(sub.ID, "outcome_at")) != oldOutcomeAt {
						t.Fatal("expiry time was overwritten")
					}
					after := f.releaseSnapshot()
					for _, table := range []string{"credprotect_restrictions", "credprotect_recoveries", "credprotect_verified_secrets"} {
						if after[table] != old[table] {
							t.Fatalf("release changed existing %s", table)
						}
					}
				}
				f.wantMode(c, h, pw(1), ModeBlocked)
				f.wantRefused(f.store.Fence(context.Background(), sub.ID, FenceSSHPassword,
					fresh(Current{Active: true, Secret: pw(1)})), ErrFenceRefused)
				before := f.releaseSnapshot()
				policy, ok := retention.Lookup("credprotect_untransmittable_proofs")
				if !ok || policy.State != retention.StateNever {
					t.Fatal("untransmittable proofs must never be swept")
				}
				if err := retention.NewSweeper(f.pool, nil).Sweep(context.Background()); err != nil {
					t.Fatal(err)
				}
				f.wantReleaseSnapshot(before)
				f.clock.Advance(time.Hour)
				if f.releaseUntransmittable(sub.ID).Released {
					t.Fatal("repeat released twice")
				}
				f.wantReleaseSnapshot(before)
			})
		}
		t.Run("operator follow-up still spends and keeps its allowance", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.block(c, h, pw(1))
			if err := f.request(c, h, pw(1)); err != nil {
				t.Fatal(err)
			}
			sub := f.reserve(c, h, pw(1), KindVerification)
			f.clock.Advance(6 * time.Minute)
			f.releaseUntransmittable(sub.ID)
			if f.allowanceRows(sub.ID) != 1 {
				t.Fatal("operator follow-up's expiry did not spend the allowance")
			}
			before := f.releaseSnapshot()
			f.releaseUntransmittable(sub.ID)
			f.wantReleaseSnapshot(before)
			f.clock.Advance(Cooldown + time.Second)
			f.wantRefused(f.request(c, h, pw(1)), ErrAllowanceUsed)
		})
		for _, point := range []string{"effects", "ending", "proof", "commit", "lost reply"} {
			t.Run("failure at "+point, func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.reserve(c, h, pw(1), KindVerification)
				f.clock.Advance(6 * time.Minute)
				before := f.releaseSnapshot()
				db := f.store
				if point == "commit" || point == "lost reply" {
					db = fixtureView(New(commitFault{pool: f.pool, afterCommit: point == "lost reply"}, WithClock(f.clock), WithProcesses(f.procs)), f)
				} else {
					table, event, when := "credprotect_untransmittable_proofs", "INSERT", ""
					if point == "effects" {
						table = "credprotect_restrictions"
					} else if point == "ending" {
						table, event, when = "credprotect_submissions", "UPDATE", "WHEN (NEW.ended_reason = 'untransmittable')"
					}
					if _, err := f.pool.Exec(context.Background(), `
						CREATE FUNCTION cp_test_release_failure() RETURNS trigger LANGUAGE plpgsql AS $$
						BEGIN RAISE EXCEPTION 'injected release failure'; END $$;
						CREATE TRIGGER cp_test_release_failure BEFORE `+event+` ON `+table+`
						FOR EACH ROW `+when+` EXECUTE FUNCTION cp_test_release_failure()`); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if _, err := f.pool.Exec(context.Background(), `DROP TRIGGER cp_test_release_failure ON `+table+`; DROP FUNCTION cp_test_release_failure()`); err != nil {
							t.Error(err)
						}
					})
				}
				res, err := db.ReleaseIfUntransmittable(context.Background(), sub.ID)
				if err == nil || !reflect.DeepEqual(res, Result{}) {
					t.Fatalf("failed release: %+v %v", res, err)
				}
				if point == "lost reply" {
					if f.slotHeld(sub.ID) || f.untransmittableProof(sub.ID).tracking != "unpassed" {
						t.Fatal("lost reply did not commit the proof and release")
					}
					before = f.releaseSnapshot()
					if f.releaseUntransmittable(sub.ID).Released {
						t.Fatal("retry changed a committed release")
					}
				}
				f.wantReleaseSnapshot(before)
			})
		}
	})
}

// @ac AC-39
func TestUntransmittable_Eligibility(t *testing.T) {
	t.Run("system-credential-protection/AC-39", func(t *testing.T) {
		t.Run("before and exactly at the deadline", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			before := f.releaseSnapshot()
			_, err := f.store.ReleaseIfUntransmittable(context.Background(), sub.ID)
			f.wantRefused(err, ErrNotUntransmittable)
			f.wantReleaseSnapshot(before)
			f.clock.Advance(sub.Deadline.Sub(f.clock.Now()))
			if !f.releaseUntransmittable(sub.ID).Released || !f.untransmittableProof(sub.ID).at.Equal(sub.Deadline) {
				t.Fatal("unpassed at the deadline was not released")
			}
		})
		for _, stage := range []FenceStage{FenceSSHPassword, FenceSudoLaunch, FenceSudoPrompt} {
			t.Run("passed "+string(stage), func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				f.activate(c, h, pw(1))
				var sub Submission
				if stage == FenceSSHPassword {
					sub = f.reserve(c, h, pw(1), KindOrdinary)
				} else {
					sub = f.reserveSudo(c, h, pw(1), KindOrdinary)
				}
				if err := f.store.Fence(context.Background(), sub.ID, stage, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
					t.Fatal(err)
				}
				f.clock.Advance(6 * time.Minute)
				before := f.releaseSnapshot()
				_, err := f.store.ReleaseIfUntransmittable(context.Background(), sub.ID)
				f.wantRefused(err, ErrNotUntransmittable)
				f.wantReleaseSnapshot(before)
			})
		}
		t.Run("untracked after a successful fence and expiry", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			sub := f.reserve(c, h, pw(1), KindOrdinary)
			f.settle(sub.ID, OutcomeNotSubmitted)
			legacy := f.boundUntracked(sub.ID)
			if err := f.store.Fence(context.Background(), legacy, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
				t.Fatal(err)
			}
			f.clock.Advance(6 * time.Minute)
			if n, err := f.store.Expire(context.Background()); err != nil || n != 1 {
				t.Fatalf("expiry: %d %v", n, err)
			}
			before := f.releaseSnapshot()
			_, err := f.store.ReleaseIfUntransmittable(context.Background(), legacy)
			f.wantRefused(err, ErrNotUntransmittable)
			f.wantReleaseSnapshot(before)
		})
		t.Run("proof storage rejects invalid evidence", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			f.clock.Advance(6 * time.Minute)
			f.releaseUntransmittable(sub.ID)
			before := f.releaseSnapshot()
			for name, query := range map[string]string{
				"untracked":          `UPDATE credprotect_untransmittable_proofs SET fence_tracking = 'untracked' WHERE submission_id = $1`,
				"passed":             `UPDATE credprotect_untransmittable_proofs SET fence_tracking = 'passed' WHERE submission_id = $1`,
				"early":              `UPDATE credprotect_untransmittable_proofs SET proved_at = deadline - interval '1 second' WHERE submission_id = $1`,
				"duplicate":          `INSERT INTO credprotect_untransmittable_proofs SELECT * FROM credprotect_untransmittable_proofs WHERE submission_id = $1`,
				"missing submission": `INSERT INTO credprotect_untransmittable_proofs SELECT '00000000-0000-0000-0000-000000000000'::uuid, fence_tracking, deadline, proved_at FROM credprotect_untransmittable_proofs WHERE submission_id = $1`,
			} {
				t.Run(name, func(t *testing.T) {
					ctx := context.Background()
					tx, err := f.pool.Begin(ctx)
					if err != nil {
						t.Fatal(err)
					}
					defer func() { _ = tx.Rollback(ctx) }()
					if _, err := tx.Exec(ctx, query, sub.ID); err == nil {
						t.Fatal("invalid proof accepted")
					}
				})
			}
			f.wantReleaseSnapshot(before)
		})
		t.Run("database time sampled after the row wait", func(t *testing.T) {
			ctx := boundedCtx(t)
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			db := fixtureView(New(f.pool, WithProcesses(f.procs)), f)
			req := f.req(c, h, pw(1), KindOrdinary)
			req.TTL = 2 * time.Second
			sub, err := db.Reserve(ctx, req)
			if err != nil {
				t.Fatal(err)
			}
			hold := f.holdTx(ctx, `SELECT id FROM credprotect_submissions WHERE id = $1 FOR UPDATE`, sub.ID)
			done := make(chan error, 1)
			go func() {
				res, err := db.ReleaseIfUntransmittable(ctx, sub.ID)
				if err == nil && !res.Released {
					err = errors.New("release did not release")
				}
				done <- err
			}()
			hold.awaitWaiter(ctx, "", sub.Deadline, done)
			f.untilDatabaseTime(ctx, sub.Deadline)
			hold.release(ctx)
			if err := receive(t, ctx, done); err != nil {
				t.Fatal(err)
			}
			if p := f.untransmittableProof(sub.ID); p.at.Before(sub.Deadline) {
				t.Fatalf("proof predates deadline: %+v", p)
			}
		})
		t.Run("a passed fence wins before the deadline", func(t *testing.T) {
			ctx := boundedCtx(t)
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			sub := f.reserve(c, h, pw(1), KindOrdinary)
			entered, proceed := make(chan int32, 1), make(chan struct{})
			fenced := make(chan error, 1)
			go func() {
				fenced <- f.store.Fence(ctx, sub.ID, FenceSSHPassword, func(ctx context.Context, r Reader) (Current, error) {
					var pid int32
					if err := r.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
						return Current{}, err
					}
					entered <- pid
					select {
					case <-proceed:
						return Current{Active: true, Secret: pw(1)}, nil
					case <-ctx.Done():
						return Current{}, ctx.Err()
					}
				})
			}()
			pid := receive(t, ctx, entered)
			released := make(chan error, 1)
			go func() { _, err := f.store.ReleaseIfUntransmittable(ctx, sub.ID); released <- err }()
			(&lockHolder{t: t, f: f, pid: pid}).awaitNWaiters(ctx, 1)
			close(proceed)
			if err := receive(t, ctx, fenced); err != nil {
				t.Fatal(err)
			}
			f.wantRefused(receive(t, ctx, released), ErrNotUntransmittable)
			if f.count(`SELECT count(*) FROM credprotect_untransmittable_proofs`) != 0 {
				t.Fatal("a passed fence also got a release proof")
			}
		})
		t.Run("release wins at the deadline", func(t *testing.T) {
			ctx := boundedCtx(t)
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			f.clock.Advance(sub.Deadline.Sub(f.clock.Now()))
			hold := f.holdTx(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "credprotect:ops")
			fenced, released := make(chan error, 1), make(chan error, 1)
			go func() {
				fenced <- f.store.Fence(ctx, sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)}))
			}()
			go func() { _, err := f.store.ReleaseIfUntransmittable(ctx, sub.ID); released <- err }()
			hold.awaitNWaiters(ctx, 2)
			hold.release(ctx)
			f.wantRefused(receive(t, ctx, fenced), ErrFenceRefused)
			if err := receive(t, ctx, released); err != nil {
				t.Fatal(err)
			}
			f.untransmittableProof(sub.ID)
		})
	})
}

func (h *lockHolder) awaitNWaiters(ctx context.Context, n int) {
	h.t.Helper()
	for {
		var waiting int
		if err := h.f.pool.QueryRow(ctx, `SELECT count(DISTINCT pid) FROM pg_locks
			WHERE NOT granted AND $1 = ANY(pg_blocking_pids(pid))`, h.pid).Scan(&waiting); err != nil {
			h.t.Fatal(err)
		}
		if waiting >= n {
			return
		}
		select {
		case <-ctx.Done():
			h.t.Fatal(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

// writeGate pauses one transaction at a named write while it holds its
// locks. A competing operation is observed waiting before the write resumes.
type writeGate struct {
	pool    *pgxpool.Pool
	match   string
	entered chan int32
	proceed chan struct{}
	once    sync.Once
}

type gatedWriteTx struct {
	pgx.Tx
	gate *writeGate
}

func (g *writeGate) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &gatedWriteTx{Tx: tx, gate: g}, nil
}

func (tx *gatedWriteTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	var waitErr error
	if strings.Contains(sql, tx.gate.match) {
		tx.gate.once.Do(func() {
			var pid int32
			if waitErr = tx.Tx.QueryRow(ctx, `SELECT pg_backend_pid()`).Scan(&pid); waitErr != nil {
				return
			}
			tx.gate.entered <- pid
			select {
			case <-tx.gate.proceed:
			case <-ctx.Done():
				waitErr = ctx.Err()
			}
		})
	}
	if waitErr != nil {
		return pgconn.CommandTag{}, waitErr
	}
	return tx.Tx.Exec(ctx, sql, args...)
}

// @ac AC-40
func TestUntransmittable_ConcurrentAndPreserved(t *testing.T) {
	t.Run("system-credential-protection/AC-40", func(t *testing.T) {
		t.Run("two releases change state once", func(t *testing.T) {
			ctx := boundedCtx(t)
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			f.clock.Advance(6 * time.Minute)
			hold := f.holdTx(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "credprotect:ops")
			type result struct {
				res Result
				err error
			}
			done := make(chan result, 2)
			for range 2 {
				go func() { r, err := f.store.ReleaseIfUntransmittable(ctx, sub.ID); done <- result{r, err} }()
			}
			hold.awaitNWaiters(ctx, 2)
			hold.release(ctx)
			n := 0
			for range 2 {
				r := receive(t, ctx, done)
				if r.err != nil {
					t.Fatal(r.err)
				}
				if r.res.Released {
					n++
				}
			}
			if n != 1 || f.count(`SELECT count(*) FROM credprotect_untransmittable_proofs`) != 1 ||
				f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id = $1`, sub.ID) != 2 {
				t.Fatal("concurrent releases were not idempotent")
			}
		})
		for _, releaseFirst := range []bool{false, true} {
			for _, outcome := range []Outcome{OutcomeVerified, OutcomeRejected} {
				t.Run(fmt.Sprintf("release first %v owner %s", releaseFirst, outcome), func(t *testing.T) {
					ctx := boundedCtx(t)
					f := newFixture(t)
					c, h := f.cred("ops"), f.host()
					sub := f.reserve(c, h, pw(1), KindVerification)
					f.clock.Advance(6 * time.Minute)
					match := "SET outcome = $2, outcome_by = 'owner'"
					if releaseFirst {
						match = "ended_reason = 'untransmittable'"
					}
					gate := &writeGate{pool: f.pool, match: match, entered: make(chan int32, 1), proceed: make(chan struct{})}
					db := fixtureView(New(gate, WithClock(f.clock), WithProcesses(f.procs)), f)
					type result struct {
						res Result
						err error
					}
					ownerDone, releaseDone := make(chan result, 1), make(chan result, 1)
					settle := func(store *Store) { r, err := store.Settle(ctx, sub.ID, outcome); ownerDone <- result{r, err} }
					release := func(store *Store) {
						r, err := store.ReleaseIfUntransmittable(ctx, sub.ID)
						releaseDone <- result{r, err}
					}
					if releaseFirst {
						go release(db.Store)
					} else {
						go settle(db.Store)
					}
					pid := receive(t, ctx, gate.entered)
					if releaseFirst {
						go settle(f.store.Store)
					} else {
						go release(f.store.Store)
					}
					(&lockHolder{t: t, f: f, pid: pid}).awaitNWaiters(ctx, 1)
					close(gate.proceed)
					a, b := receive(t, ctx, ownerDone), receive(t, ctx, releaseDone)
					if a.err != nil || b.err != nil || !a.res.Late || a.res.Released == releaseFirst || b.res.Released != releaseFirst {
						t.Fatalf("owner %+v %v release %+v %v", a.res, a.err, b.res, b.err)
					}
					wantEnd, wantProofs := PrerequisiteOwner, 0
					if releaseFirst {
						wantEnd, wantProofs = PrerequisiteUntransmittable, 1
						if str(f.submissionField(sub.ID, "late_outcome")) != string(outcome) {
							t.Fatal("late report lost")
						}
						if str(f.submissionField(sub.ID, "outcome")) != "unknown" || str(f.submissionField(sub.ID, "outcome_by")) != "expiry" {
							t.Fatal("expiry evidence lost")
						}
					} else if str(f.submissionField(sub.ID, "outcome")) != string(outcome) || str(f.submissionField(sub.ID, "outcome_by")) != "owner" {
						t.Fatal("owner outcome overwritten")
					}
					if str(f.submissionField(sub.ID, "ended_reason")) != wantEnd || f.count(`SELECT count(*) FROM credprotect_untransmittable_proofs WHERE submission_id = $1`, sub.ID) != wantProofs {
						t.Fatal("winner's end or proof overwritten")
					}
					if f.count(`SELECT count(*) FROM credprotect_recoveries WHERE submission_id = $1`, sub.ID) != 0 {
						t.Fatal("late success granted recovery")
					}
					if outcome == OutcomeRejected && f.allowanceRows(sub.ID) != 1 {
						t.Fatal("owner rejection lost its restrictive effects")
					}
					before := f.releaseSnapshot()
					f.releaseUntransmittable(sub.ID)
					f.wantReleaseSnapshot(before)
				})
			}
		}
		t.Run("termination record is preserved", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.uncertainInitial(c, h, pw(1), "termination")
			f.clock.Advance(6 * time.Minute)
			before := f.releaseSnapshot()
			if f.releaseUntransmittable(sub.ID).Released {
				t.Fatal("termination released twice")
			}
			f.wantReleaseSnapshot(before)
			if str(f.submissionField(sub.ID, "ended_reason")) != PrerequisiteTermination {
				t.Fatal("termination record overwritten")
			}
		})
	})
}

// @ac AC-41
func TestUntransmittable_RecoveryPrerequisite(t *testing.T) {
	t.Run("system-credential-protection/AC-41", func(t *testing.T) {
		t.Run("expiry release request and exact-match recovery without an override", func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			c, h := f.cred("ops"), f.host()
			sub := f.uncertainInitial(c, h, pw(1), "expiry")
			f.releaseUntransmittable(sub.ID)
			proof := f.untransmittableProof(sub.ID)
			f.wantRefused(f.request(c, h, pw(1)), ErrCooldown)
			f.clock.Advance(Cooldown + time.Second)
			id, err := f.store.RequestVerification(ctx, c, h, pw(1), f.user)
			if err != nil {
				t.Fatal(err)
			}
			var pre string
			var initial uuid.UUID
			var bound *int
			if err := f.pool.QueryRow(ctx, `SELECT prerequisite, initial_submission_id, bound_acknowledged
				FROM credprotect_verification_requests WHERE id = $1`, id).Scan(&pre, &initial, &bound); err != nil {
				t.Fatal(err)
			}
			if pre != PrerequisiteUntransmittable || initial != sub.ID || bound != nil {
				t.Fatal("request did not record untransmittable proof without an override")
			}
			follow := f.reserve(c, h, pw(1), KindVerification)
			if err := f.store.Fence(ctx, follow.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
				t.Fatal(err)
			}
			if f.settle(follow.ID, OutcomeVerified).Recovery == uuid.Nil {
				t.Fatal("exact match did not recover")
			}
			f.wantMode(c, h, pw(1), ModeActive)
			if f.status(c, h, pw(1)).O != 0 || f.count(`SELECT count(*) FROM credprotect_submissions WHERE overridden_at IS NOT NULL`) != 0 {
				t.Fatal("recovery used an override")
			}
			if got := f.untransmittableProof(sub.ID); !reflect.DeepEqual(got, proof) {
				t.Fatal("recovery changed the proof")
			}
		})
		for _, stage := range []string{"request", "reserve", "fence"} {
			for _, damage := range []string{"missing proof", "wrong deadline"} {
				t.Run(stage+" refuses "+damage, func(t *testing.T) {
					f := newFixture(t)
					ctx := context.Background()
					c, h := f.cred("ops"), f.host()
					sub := f.uncertainInitial(c, h, pw(1), "expiry")
					f.releaseUntransmittable(sub.ID)
					f.clock.Advance(Cooldown + time.Second)
					if stage != "request" {
						if err := f.request(c, h, pw(1)); err != nil {
							t.Fatal(err)
						}
					}
					var follow Submission
					if stage == "fence" {
						follow = f.reserve(c, h, pw(1), KindVerification)
					}
					query := `DELETE FROM credprotect_untransmittable_proofs WHERE submission_id = $1`
					if damage == "wrong deadline" {
						query = `UPDATE credprotect_untransmittable_proofs SET deadline = deadline - interval '1 second' WHERE submission_id = $1`
					}
					if _, err := f.pool.Exec(ctx, query, sub.ID); err != nil {
						t.Fatal(err)
					}
					before := f.releaseSnapshot()
					var err error
					switch stage {
					case "request":
						_, err = f.store.RequestVerification(ctx, c, h, pw(1), f.user)
					case "reserve":
						_, err = f.store.Reserve(ctx, f.req(c, h, pw(1), KindVerification))
					case "fence":
						err = f.store.Fence(ctx, follow.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)}))
						f.wantRefused(err, ErrFenceRefused)
					}
					f.wantRefused(err, ErrRecoveryPrerequisite)
					f.wantReleaseSnapshot(before)
				})
			}
		}
	})
}
