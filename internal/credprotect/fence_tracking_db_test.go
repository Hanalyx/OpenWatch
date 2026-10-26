// @spec system-credential-protection

package credprotect

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// passage is a submission's fence tracking as stored.
type passage struct {
	tracking string
	at       *time.Time
	stage    *string
}

func (f *fixture) passage(id uuid.UUID) passage {
	f.t.Helper()
	return readPassage(f.t, f.pool, id)
}

func readPassage(t *testing.T, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id uuid.UUID) passage {
	t.Helper()
	var p passage
	if err := q.QueryRow(context.Background(), `
		SELECT fence_tracking, fence_passed_at, fence_stage FROM credprotect_submissions WHERE id = $1`,
		id).Scan(&p.tracking, &p.at, &p.stage); err != nil {
		t.Fatalf("read fence tracking: %v", err)
	}
	return p
}

func (f *fixture) wantPassage(id uuid.UUID, tracking string, stage FenceStage, at time.Time) {
	f.t.Helper()
	p := f.passage(id)
	if p.tracking != tracking {
		f.t.Fatalf("fence_tracking = %s, want %s", p.tracking, tracking)
	}
	if tracking != "passed" {
		if p.at != nil || p.stage != nil {
			f.t.Fatalf("%s row records a passage: at=%v stage=%v", tracking, p.at, p.stage)
		}
		return
	}
	if p.at == nil || p.stage == nil || *p.stage != string(stage) || !p.at.Equal(at) {
		f.t.Fatalf("passage at=%v stage=%v, want %s at %s", p.at, p.stage, stage, at)
	}
}

// legacySubmission inserts a held submission as a version that does not
// track writes one: every fence-tracking column omitted. It copies the
// reservation columns of from, which must have released its slot.
func (f *fixture) legacySubmission(from uuid.UUID) uuid.UUID {
	f.t.Helper()
	id := newID()
	if _, err := f.pool.Exec(context.Background(), `
		INSERT INTO credprotect_submissions
		       (id, identity_id, class, username, credential_id, host_id, kind, stage, secret_kind,
		        alias_key_ids, alias_ids, owner_machine, owner_pid, owner_start, reserved_at, deadline,
		        snapshot, slot_held)
		SELECT $2, identity_id, class, username, credential_id, host_id, kind, stage, secret_kind,
		       alias_key_ids, alias_ids, owner_machine, owner_pid, owner_start, $3, $4, snapshot, true
		  FROM credprotect_submissions WHERE id = $1`,
		from, id, f.clock.Now(), f.clock.Now().Add(5*time.Minute)); err != nil {
		f.t.Fatalf("insert legacy submission: %v", err)
	}
	return id
}

// commitFault is a TxBeginner whose transactions fail at commit. With
// afterCommit set the commit happens and only its acknowledgment is lost.
type commitFault struct {
	pool        *pgxpool.Pool
	afterCommit bool
}

func (c commitFault) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := c.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return faultTx{Tx: tx, afterCommit: c.afterCommit}, nil
}

type faultTx struct {
	pgx.Tx
	afterCommit bool
}

func (t faultTx) Commit(ctx context.Context) error {
	if t.afterCommit {
		if err := t.Tx.Commit(ctx); err != nil {
			return err
		}
		return errors.New("connection lost before the commit was acknowledged")
	}
	_ = t.Tx.Rollback(ctx)
	return errors.New("commit failed")
}

// @ac AC-34
// AC-34: a reservation starts unpassed. The first fence that admits records
// its passage, with its stage and database time, in its own transaction.
// Every later fence runs every check and can refuse; one that admits keeps
// the first passage; one that refuses leaves it.
func TestFenceTracking_Passage(t *testing.T) {
	t.Run("system-credential-protection/AC-34", func(t *testing.T) {
		ctx := context.Background()
		// cur is built after each fixture: pw identifies the secret with the
		// keyring newFixture installs.
		cur := func() Current { return Current{Active: true, Secret: pw(1)} }
		t.Run("a reservation starts unpassed, and a refused fence leaves it", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			sub := f.reserve(c, h, pw(1), KindOrdinary)
			f.wantPassage(sub.ID, "unpassed", "", time.Time{})
			if _, err := f.prepareSecret(ctx, c, h, pw(2)); err != nil {
				t.Fatal(err)
			}
			f.wantRefused(f.store.Fence(ctx, sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})),
				ErrFenceRefused)
			f.wantPassage(sub.ID, "unpassed", "", time.Time{})
		})
		t.Run("sudo's launch fence, then its prompt fence", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			sub := f.reserveSudo(c, h, pw(1), KindOrdinary)
			first := f.clock.Now()
			if err := f.store.Fence(ctx, sub.ID, FenceSudoLaunch, fresh(cur())); err != nil {
				t.Fatal(err)
			}
			f.wantPassage(sub.ID, "passed", FenceSudoLaunch, first)
			f.clock.Advance(time.Second)
			if err := f.store.Fence(ctx, sub.ID, FenceSudoPrompt, fresh(cur())); err != nil {
				t.Fatal(err)
			}
			f.wantPassage(sub.ID, "passed", FenceSudoLaunch, first)
		})
		t.Run("a later fence still checks, and its refusal leaves the passage", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			sub := f.reserveSudo(c, h, pw(1), KindOrdinary)
			first := f.clock.Now()
			if err := f.store.Fence(ctx, sub.ID, FenceSudoLaunch, fresh(cur())); err != nil {
				t.Fatal(err)
			}
			f.clock.Advance(time.Second)
			for name, read := range map[string]Current{
				"secret changed": {Active: true, Secret: pw(2)},
				"deactivated":    {Active: false, Secret: pw(1)},
			} {
				t.Run(name, func(t *testing.T) {
					edit := `UPDATE credentials SET encrypted_password=encrypted_password || '\x00'::bytea WHERE id=$1`
					if !read.Active {
						edit = `UPDATE credentials SET is_active=false WHERE id=$1`
					}
					if _, err := f.pool.Exec(ctx, edit, c); err != nil {
						t.Fatal(err)
					}
					f.wantRefused(f.store.Fence(ctx, sub.ID, FenceSudoPrompt, fresh(read)), ErrFenceRefused)
					f.wantPassage(sub.ID, "passed", FenceSudoLaunch, first)
				})
			}
			f.clock.Advance(5 * time.Minute)
			f.wantRefused(f.store.Fence(ctx, sub.ID, FenceSudoPrompt, fresh(cur())), ErrFenceRefused)
			f.wantPassage(sub.ID, "passed", FenceSudoLaunch, first)
		})
		t.Run("a restriction that appears after the first passage refuses the next fence", func(t *testing.T) {
			g := newFixture(t)
			gh := g.host()
			lc := g.localCred("ops")
			g.confirm(gh, "ops")
			g.activate(lc, gh, pw(1))
			uc := g.cred("ops")
			g.activate(uc, g.host(), pw(1))
			held := g.reserveSudo(lc, gh, pw(1), KindOrdinary)
			first := g.clock.Now()
			if err := g.store.Fence(ctx, held.ID, FenceSudoLaunch, fresh(cur())); err != nil {
				t.Fatal(err)
			}
			g.block(uc, g.host(), pw(1))
			g.wantRefused(g.store.Fence(ctx, held.ID, FenceSudoPrompt, fresh(cur())), ErrBlocked)
			g.wantPassage(held.ID, "passed", FenceSudoLaunch, first)
		})
		t.Run("with database time, the passage is the fence's own sample", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			db := fixtureView(New(f.pool, WithProcesses(f.procs)), f)
			sub, err := db.Reserve(ctx, f.req(c, h, pw(1), KindOrdinary))
			if err != nil {
				t.Fatal(err)
			}
			var before, after time.Time
			if err := f.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&before); err != nil {
				t.Fatal(err)
			}
			if err := db.Fence(ctx, sub.ID, FenceSSHPublicKey, fresh(cur())); err != nil {
				t.Fatal(err)
			}
			if err := f.pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&after); err != nil {
				t.Fatal(err)
			}
			p := f.passage(sub.ID)
			if p.tracking != "passed" || p.stage == nil || *p.stage != string(FenceSSHPublicKey) ||
				p.at == nil || p.at.Before(before) || p.at.After(after) || !p.at.Before(sub.Deadline) {
				t.Fatalf("passage %+v, want publickey within [%s, %s] and before %s", p, before, after, sub.Deadline)
			}
		})
		t.Run("an unknown stage is refused and records nothing", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			sub := f.reserve(c, h, pw(1), KindOrdinary)
			for _, stage := range []FenceStage{"", "ssh"} {
				f.wantRefused(f.store.Fence(ctx, sub.ID, stage, fresh(cur())), ErrFenceRefused)
			}
			f.wantPassage(sub.ID, "unpassed", "", time.Time{})
		})
	})
}

// @ac AC-35
// AC-35: Fence returns success only after its passage has committed. A
// failed commit returns an error and leaves the row unpassed; a commit whose
// acknowledgment is lost also returns an error, so the caller sends nothing,
// and the row says passed, which only ever withholds an untransmittable
// release.
func TestFenceTracking_CommitBeforeProceed(t *testing.T) {
	t.Run("system-credential-protection/AC-35", func(t *testing.T) {
		ctx := context.Background()
		// cur is built after each fixture: pw identifies the secret with the
		// keyring newFixture installs.
		cur := func() Current { return Current{Active: true, Secret: pw(1)} }
		for _, c := range []struct {
			name        string
			afterCommit bool
			want        string
		}{
			{"the commit fails", false, "unpassed"},
			{"the commit's acknowledgment is lost", true, "passed"},
		} {
			t.Run(c.name, func(t *testing.T) {
				f := newFixture(t)
				cr, h := f.cred("ops"), f.host()
				f.activate(cr, h, pw(1))
				sub := f.reserve(cr, h, pw(1), KindOrdinary)
				faulty := fixtureView(New(commitFault{pool: f.pool, afterCommit: c.afterCommit},
					WithClock(f.clock), WithProcesses(f.procs)), f)
				err := faulty.Fence(ctx, sub.ID, FenceSSHPassword, fresh(cur()))
				if err == nil || !strings.Contains(err.Error(), "credprotect: commit:") {
					t.Fatalf("err = %v, want the commit's failure", err)
				}
				if got := f.passage(sub.ID).tracking; got != c.want {
					t.Fatalf("fence_tracking = %s, want %s", got, c.want)
				}
			})
		}
	})
}

// @ac AC-36
// AC-36: the database itself allows only unpassed to passed, never changes
// a recorded passage, and never accepts a row inserted as passed or a
// passage missing its time or stage.
func TestFenceTracking_DatabaseGuard(t *testing.T) {
	t.Run("system-credential-protection/AC-36", func(t *testing.T) {
		ctx := context.Background()
		f := newFixture(t)
		c, h := f.cred("ops"), f.host()
		f.activate(c, h, pw(1))
		passed := f.reserve(c, h, pw(1), KindOrdinary)
		if err := f.store.Fence(ctx, passed.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
			t.Fatal(err)
		}
		f.settle(passed.ID, OutcomeVerified)
		unpassed := f.reserve(c, h, pw(1), KindOrdinary)
		f.settle(unpassed.ID, OutcomeNotSubmitted)
		untracked := f.legacySubmission(unpassed.ID)

		rejected := map[string]struct {
			sql string
			id  uuid.UUID
		}{
			"passed back to unpassed": {`UPDATE credprotect_submissions SET fence_tracking = 'unpassed',
				fence_passed_at = NULL, fence_stage = NULL WHERE id = $1`, passed.ID},
			"passed to untracked": {`UPDATE credprotect_submissions SET fence_tracking = 'untracked',
				fence_passed_at = NULL, fence_stage = NULL WHERE id = $1`, passed.ID},
			"a passage's time changed":  {`UPDATE credprotect_submissions SET fence_passed_at = fence_passed_at + interval '1 second' WHERE id = $1`, passed.ID},
			"a passage's stage changed": {`UPDATE credprotect_submissions SET fence_stage = 'sudo_prompt' WHERE id = $1`, passed.ID},
			"unpassed to untracked":     {`UPDATE credprotect_submissions SET fence_tracking = 'untracked' WHERE id = $1`, unpassed.ID},
			"untracked to unpassed":     {`UPDATE credprotect_submissions SET fence_tracking = 'unpassed' WHERE id = $1`, untracked},
			"untracked to passed": {`UPDATE credprotect_submissions SET fence_tracking = 'passed',
				fence_passed_at = clock_timestamp(), fence_stage = 'ssh_password' WHERE id = $1`, untracked},
			"a passage without its stage": {`UPDATE credprotect_submissions SET fence_tracking = 'passed',
				fence_passed_at = clock_timestamp() WHERE id = $1`, unpassed.ID},
			"a passage without its time": {`UPDATE credprotect_submissions SET fence_tracking = 'passed',
				fence_stage = 'ssh_password' WHERE id = $1`, unpassed.ID},
			"an unknown stage": {`UPDATE credprotect_submissions SET fence_tracking = 'passed',
				fence_passed_at = clock_timestamp(), fence_stage = 'ssh' WHERE id = $1`, unpassed.ID},
			"an insert claiming passed": {`INSERT INTO credprotect_submissions
				(id, identity_id, class, username, credential_id, host_id, kind, stage, secret_kind, alias_key_ids,
				 alias_ids, owner_machine, owner_pid, owner_start, reserved_at, deadline, snapshot, slot_held,
				 fence_tracking, fence_passed_at, fence_stage)
				SELECT gen_random_uuid(), identity_id, class, username, credential_id, host_id, kind, stage,
				       secret_kind, alias_key_ids, alias_ids, owner_machine, owner_pid, owner_start, reserved_at,
				       deadline, snapshot, false, 'passed', clock_timestamp(), 'ssh_password'
				  FROM credprotect_submissions WHERE id = $1`, unpassed.ID},
		}
		before := map[uuid.UUID]passage{}
		for _, id := range []uuid.UUID{passed.ID, unpassed.ID, untracked} {
			before[id] = f.passage(id)
		}
		for name, r := range rejected {
			t.Run(name, func(t *testing.T) {
				if _, err := f.pool.Exec(ctx, r.sql, r.id); err == nil {
					t.Fatal("the database accepted it")
				}
			})
		}
		for id, want := range before {
			if got := f.passage(id); got.tracking != want.tracking {
				t.Fatalf("fence_tracking changed from %s to %s", want.tracking, got.tracking)
			}
		}
		// The one allowed transition, made directly.
		if _, err := f.pool.Exec(ctx, `UPDATE credprotect_submissions SET fence_tracking = 'passed',
			fence_passed_at = clock_timestamp(), fence_stage = 'sudo_launch' WHERE id = $1`, unpassed.ID); err != nil {
			t.Fatalf("unpassed to passed: %v", err)
		}
	})
}

// @ac AC-37
// AC-37: mixed versions and rollback. A row written by a version that does
// not track is untracked. A tracking fence admits it only if every check
// passes and leaves it untracked, because a passage recorded now could not
// show whether an earlier transmission happened; untracked never changes,
// so such a row can never qualify for an untransmittable release, which
// requires unpassed. Writes by an older binary leave every state as it was.
// Rolling 0070 back and applying it again makes every row untracked: no
// recorded history returns as unpassed.
func TestFenceTracking_MixedVersions(t *testing.T) {
	t.Run("system-credential-protection/AC-37", func(t *testing.T) {
		ctx := context.Background()
		// cur is built after each fixture: pw identifies the secret with the
		// keyring newFixture installs.
		cur := func() Current { return Current{Active: true, Secret: pw(1)} }
		t.Run("a legacy row is untracked, and a tracking fence leaves it so", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			f.activate(c, h, pw(1))
			old := f.reserve(c, h, pw(1), KindOrdinary)
			f.settle(old.ID, OutcomeNotSubmitted)
			legacy := f.legacySubmission(old.ID)
			f.wantPassage(legacy, "untracked", "", time.Time{})
			f.wantRefused(f.store.Fence(ctx, legacy, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(2)})),
				ErrFenceRefused)
			f.wantPassage(legacy, "untracked", "", time.Time{})
			f.wantRefused(f.store.Fence(ctx, legacy, FenceSSHPassword, fresh(cur())), ErrAccountBindingMissing)
			f.settle(legacy, OutcomeNotSubmitted)
			bound := f.boundUntracked(old.ID)
			if err := f.store.Fence(ctx, bound, FenceSSHPassword, fresh(cur())); err != nil {
				t.Fatalf("fully bound untracked fence: %v", err)
			}
			f.wantPassage(bound, "untracked", "", time.Time{})
			f.clock.Advance(10 * time.Minute)
			f.wantRefused(f.store.Fence(ctx, bound, FenceSSHPassword, fresh(cur())), ErrFenceRefused)
			f.wantPassage(bound, "untracked", "", time.Time{})
		})

		// rows creates one submission in each tracking state, all ended so
		// their slots are free, on separate usernames.
		rows := func(f *fixture) (passed, unpassed, untracked uuid.UUID) {
			for i, name := range []string{"p", "u", "l"} {
				c, h := f.cred(name), f.host()
				f.activate(c, h, pw(1))
				s := f.reserve(c, h, pw(1), KindOrdinary)
				switch i {
				case 0:
					if err := f.store.Fence(ctx, s.ID, FenceSSHPassword, fresh(cur())); err != nil {
						t.Fatal(err)
					}
					passed = s.ID
				case 1:
					unpassed = s.ID
				case 2:
					f.settle(s.ID, OutcomeNotSubmitted)
					untracked = f.legacySubmission(s.ID)
				}
			}
			return
		}

		t.Run("an older binary's writes leave every state as it was", func(t *testing.T) {
			f := newFixture(t)
			passed, unpassed, untracked := rows(f)
			want := map[uuid.UUID]passage{}
			for _, id := range []uuid.UUID{passed, unpassed, untracked} {
				want[id] = f.passage(id)
			}
			// An older binary ends and settles submissions with no knowledge
			// of the tracking columns.
			for id := range want {
				if _, err := f.pool.Exec(ctx, `
					UPDATE credprotect_submissions
					   SET slot_held = false, ended_at = $2, outcome = 'unknown', outcome_by = 'expiry', outcome_at = $2
					 WHERE id = $1`, id, f.clock.Now()); err != nil {
					t.Fatal(err)
				}
			}
			for id, w := range want {
				got := f.passage(id)
				if got.tracking != w.tracking || (w.at != nil && !got.at.Equal(*w.at)) ||
					(w.stage != nil && *got.stage != *w.stage) {
					t.Fatalf("after an older binary's write: %+v, want %+v", got, w)
				}
			}
		})

		t.Run("rolling 0070 back and applying it again leaves no row unpassed", func(t *testing.T) {
			f := newFixture(t)
			passed, unpassed, untracked := rows(f)
			src, err := os.ReadFile("../db/migrations/0070_credential_protection_fence_tracking.sql")
			if err != nil {
				t.Fatal(err)
			}
			up, down, ok := strings.Cut(string(src), "-- +goose Down")
			if !ok || !strings.Contains(up, "-- +goose Up") {
				t.Fatal("0070 has no Up and Down sections")
			}
			// DDL is transactional: the round trip runs in one transaction,
			// rolled back at the end, so the package's database is unchanged.
			tx, err := f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = tx.Rollback(context.Background()) })
			if _, err := tx.Exec(ctx, down); err != nil {
				t.Fatalf("down: %v", err)
			}
			if _, err := tx.Exec(ctx, up); err != nil {
				t.Fatalf("up: %v", err)
			}
			for _, id := range []uuid.UUID{passed, unpassed, untracked} {
				if p := readPassage(t, tx, id); p.tracking != "untracked" || p.at != nil || p.stage != nil {
					t.Fatalf("after rollback and reapply: %+v, want untracked with no passage", p)
				}
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM credprotect_submissions WHERE fence_tracking <> 'untracked'`).Scan(&n); err != nil {
				t.Fatal(err)
			}
			if n != 0 {
				t.Fatalf("%d rows are not untracked after rollback and reapply", n)
			}
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			if p := f.passage(passed); p.tracking != "passed" {
				t.Fatalf("the round trip leaked out of its transaction: %+v", p)
			}
		})
	})
}

// boundUntracked isolates tracking from account-binding compatibility.
func (f *fixture) boundUntracked(from uuid.UUID) uuid.UUID {
	f.t.Helper()
	id := newID()
	_, err := f.pool.Exec(context.Background(), `INSERT INTO credprotect_submissions
 (id,identity_id,class,username,credential_id,host_id,kind,stage,secret_kind,alias_key_ids,alias_ids,
 owner_machine,owner_pid,owner_start,reserved_at,deadline,snapshot,slot_held,
 owner_registration_id,verification_origin,verification_request_id,
 binding_version,bound_host_id,bound_credential_id,bound_hostname,bound_ip,bound_port,bound_login,
 bound_host_revision,bound_credential_revision,bound_root_id,bound_host_record_id,bound_keyring_generation,bound_keyring_digest)
 SELECT $2,identity_id,class,username,credential_id,host_id,kind,stage,secret_kind,alias_key_ids,alias_ids,
 owner_machine,owner_pid,owner_start,$3,$4,snapshot,true,
 owner_registration_id,verification_origin,verification_request_id,
 binding_version,bound_host_id,bound_credential_id,bound_hostname,bound_ip,bound_port,bound_login,
 bound_host_revision,bound_credential_revision,bound_root_id,bound_host_record_id,bound_keyring_generation,bound_keyring_digest
 FROM credprotect_submissions WHERE id=$1`, from, id, f.clock.Now(), f.clock.Now().Add(5*time.Minute))
	if err != nil {
		f.t.Fatal(err)
	}
	f.prepareMu.Lock()
	f.subAuth[id] = f.subAuth[from]
	f.prepareMu.Unlock()
	return id
}
