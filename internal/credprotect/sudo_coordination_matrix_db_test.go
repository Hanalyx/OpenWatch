//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func sudoCoordPause(t *testing.T, sf *sudoFixture, table, event string) *lockHolder {
	t.Helper()
	ctx := boundedCtx(t)
	sql := `CREATE FUNCTION sudo_coord_pause() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_advisory_xact_lock(17632,2); RETURN NEW; END $$; CREATE TRIGGER zz_sudo_coord_pause BEFORE ` + event + ` ON ` + pgx.Identifier{table}.Sanitize() + ` FOR EACH ROW EXECUTE FUNCTION sudo_coord_pause()`
	if _, err := sf.f.pool.Exec(ctx, sql); err != nil {
		t.Fatal(err)
	}
	return sf.f.holdTx(ctx, `SELECT pg_advisory_xact_lock(17632,2)`)
}
func sudoCoordWaiter(t *testing.T, sf *sudoFixture, ctx context.Context, blocker int32, done <-chan error) int32 {
	t.Helper()
	for {
		var pid int32
		err := sf.f.pool.QueryRow(ctx, `SELECT l.pid FROM pg_locks l WHERE NOT l.granted AND $1=ANY(pg_blocking_pids(l.pid)) LIMIT 1`, blocker).Scan(&pid)
		if err == nil {
			return pid
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		select {
		case err := <-done:
			t.Fatalf("coordination operation skipped barrier: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
}

// @spec system-credential-protection
// @ac AC-94
func TestSudoCoordinationIssueRevokeOrders(t *testing.T) {
	t.Run("system-credential-protection/AC-94", func(t *testing.T) {
		for _, first := range []string{"issue", "revoke"} {
			t.Run(first+"-first", func(t *testing.T) {
				sf := newSudoFixture(t)
				ctx := boundedCtx(t)
				old := sf.issue(t)
				c := sf.begin(t)
				var calls atomic.Int32
				verify := sf.issuer.source.verify
				sf.issuer.source.verify = func(ctx context.Context, raw []byte, v SudoValidationContext) (sudoReceipt, error) {
					calls.Add(1)
					return verify(ctx, raw, v)
				}
				before := sudoAcceptanceSnapshot(t, sf.f)
				table := "credprotect_sudo_profiles"
				if first == "revoke" {
					table = "credprotect_sudo_revocations"
				}
				hold := sudoCoordPause(t, sf, table, "INSERT")
				issue, revoke := make(chan error, 1), make(chan error, 1)
				var ref SudoProfileReference
				doIssue := func() { var err error; ref, err = sf.issuer.Commit(ctx, c, sf.artifact(c)); issue <- err }
				doRevoke := func() {
					revoke <- NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, old.id, SudoEvidenceActor{sf.f.user, newID(), "ordered issuer revocation"})
				}
				if first == "issue" {
					go doIssue()
					pid := sudoCoordWaiter(t, sf, ctx, hold.pid, issue)
					go doRevoke()
					sudoCoordWaiter(t, sf, ctx, pid, revoke)
				} else {
					go doRevoke()
					pid := sudoCoordWaiter(t, sf, ctx, hold.pid, revoke)
					go doIssue()
					sudoCoordWaiter(t, sf, ctx, pid, issue)
				}
				hold.release(ctx)
				ie, re := receive(t, ctx, issue), receive(t, ctx, revoke)
				if re != nil {
					t.Fatal("ordered revocation", re)
				}
				count := 1
				if first == "issue" {
					count = 2
					if ie != nil || ref.id == uuid.Nil {
						t.Fatal("issuance before revoke control", ie)
					}
				} else if !errors.Is(ie, ErrSudoProfileStale) || ref != (SudoProfileReference{}) {
					t.Fatal("revocation-first issuance rebased", ie)
				}
				if calls.Load() != 1 || sudoCount(t, sf.f, "credprotect_sudo_profiles") != count || sudoCount(t, sf.f, "credprotect_sudo_evidence") != count || sudoCount(t, sf.f, "credprotect_sudo_revocations") != 1 {
					t.Fatal("race replayed validation or left partial evidence")
				}
				gate, epoch := sudoIsolationEpoch(t, sf, old)
				if gate == uuid.Nil || epoch != 2 || sudoEpoch(t, sf) != 1 {
					t.Fatal("race changed wrong epoch")
				}
				after := sudoAcceptanceSnapshot(t, sf.f)
				for table, digest := range before {
					if table != "credprotect_sudo_profiles" && table != "credprotect_sudo_evidence" && table != "credprotect_sudo_account_gates" && table != "credprotect_sudo_revocations" && after[table] != digest {
						t.Errorf("issue/revoke changed unrelated %s", table)
					}
				}
				refs := []SudoProfileReference{old}
				if ref.id != uuid.Nil {
					refs = append(refs, ref)
				}
				for _, r := range refs {
					if _, err := sf.f.StoreBase().Reserve(ctx, sudoMatrixRequest(sf, r)); !errors.Is(err, ErrSudoProfileStale) {
						t.Fatal("revocation left racing profile usable", err)
					}
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-94
func TestSudoCoordinationGuardCollisionSinglePool(t *testing.T) {
	t.Run("system-credential-protection/AC-94", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		var h1, h2 uuid.UUID
		if err := sf.f.pool.QueryRow(ctx, `WITH keys AS MATERIALIZED (SELECT md5(i::text)::uuid h,openwatch_sudo_policy_key(md5(i::text)::uuid) k FROM generate_series(1,200000) i) SELECT min(h::text)::uuid,max(h::text)::uuid FROM keys GROUP BY k HAVING count(*)>1 LIMIT 1`).Scan(&h1, &h2); err != nil {
			t.Fatal("derive real policy-key collision", err)
		}
		original := sudoSchemaRow(t, sf, "hosts", "id", sf.host)
		for i, h := range []uuid.UUID{h1, h2} {
			tx, err := sf.f.pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			sudoSchemaSetupInsert(t, tx, "hosts", sudoSchemaClone(t, original, map[string]any{"id": h, "hostname": fmt.Sprintf("collision-%d", i)}))
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
		}
		a := accountAuth(t, sf.f, h1, "collision-a", "collision-secret-a")
		b := accountAuth(t, sf.f, h2, "collision-b", "collision-secret-b")
		d1, d2 := sf.descriptor, sf.descriptor
		d1.HostID = h1
		d1.Username = a.Account().username
		d2.HostID = h2
		d2.Username = b.Account().username
		_ = sudoMatrixIssue(t, sf, a, d1)
		ref := sudoMatrixIssue(t, sf, b, d2)
		before := sudoAcceptanceSnapshot(t, sf.f)
		hold := sf.f.holdTx(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, h1)
		if _, err := hold.tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, h2); err == nil || !strings.Contains(err.Error(), "one host per sudo transaction") {
			t.Fatal("collision reused another host marker", err)
		}
		hold.release(ctx)
		wantSudoAcceptanceSnapshot(t, sf.f, before)
		config := sf.f.pool.Config().Copy()
		config.MaxConns = 1
		config.MinConns = 0
		pool, err := pgxpool.NewWithConfig(ctx, config)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		store := New(pool, WithClock(sf.f.clock))
		store.sudoSources = sf.f.StoreBase().sudoSources
		request := Request{Authentication: b, Kind: KindVerification, Stage: "sudo", Owner: owner, TTL: time.Hour, Sudo: &SudoAdmission{SudoProfileReference{store, ref.id}, d2}}
		hold = sf.f.holdTx(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, h1)
		wait, cancel := context.WithCancel(ctx)
		defer cancel()
		done := make(chan error, 1)
		go func() { _, err := store.Reserve(wait, request); done <- err }()
		hold.awaitWaiter(ctx, "", time.Now().Add(10*time.Second), done)
		cancel()
		if err := receive(t, ctx, done); err == nil {
			t.Fatal("colliding guard cancellation admitted")
		}
		wantSudoAcceptanceSnapshot(t, sf.f, before)
		hold.release(ctx)
		sub, err := store.Reserve(ctx, request)
		if err != nil {
			t.Fatal("one-connection admission after collision", err)
		}
		for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
			if err := store.Fence(ctx, sub.ID, stage, b); err != nil {
				t.Fatal("one-connection fence used an extra connection", err)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-94
func TestSudoCoordinationParentDeletionOrders(t *testing.T) {
	t.Run("system-credential-protection/AC-94", func(t *testing.T) {
		for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
			for _, first := range []string{"delete", "fence"} {
				t.Run(string(stage)+"/"+first+"-first", func(t *testing.T) {
					sf := newSudoFixture(t)
					ctx := boundedCtx(t)
					sub := sf.reserve(t, sf.issue(t))
					fd, dd := make(chan error, 1), make(chan error, 1)
					if first == "delete" {
						hold := sf.f.holdTx(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, sf.host)
						go func() { fd <- sf.f.StoreBase().Fence(ctx, sub.ID, stage, sf.auth) }()
						hold.awaitWaiter(ctx, "", time.Now().Add(10*time.Second), fd)
						if _, err := hold.tx.Exec(ctx, `DELETE FROM hosts WHERE id=$1`, sf.host); err != nil {
							t.Fatal("parent deletion waited on an early submission lock", err)
						}
						if err := hold.tx.Commit(ctx); err != nil {
							t.Fatal(err)
						}
						if err := receive(t, ctx, fd); !errors.Is(err, ErrFenceRefused) {
							t.Fatal("deleted host passed fence", err)
						}
					} else {
						hold := sudoCoordPause(t, sf, "credprotect_submissions", "UPDATE")
						go func() { fd <- sf.f.StoreBase().Fence(ctx, sub.ID, stage, sf.auth) }()
						pid := sudoCoordWaiter(t, sf, ctx, hold.pid, fd)
						go func() {
							dd <- sf.f.StoreBase().inTx(ctx, func(tx pgx.Tx) error {
								if _, err := tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, sf.host); err != nil {
									return err
								}
								_, err := tx.Exec(ctx, `DELETE FROM hosts WHERE id=$1`, sf.host)
								return err
							})
						}()
						sudoCoordWaiter(t, sf, ctx, pid, dd)
						hold.release(ctx)
						if err := receive(t, ctx, fd); err != nil {
							t.Fatal("fence-before-delete control", err)
						}
						if err := receive(t, ctx, dd); err != nil {
							t.Fatal("guarded parent deletion", err)
						}
					}
					var retained bool
					if err := sf.f.pool.QueryRow(ctx, `SELECT host_id IS NULL AND bound_host_id=$2 AND (fence_tracking='passed')=$3 FROM credprotect_submissions WHERE id=$1`, sub.ID, sf.host, first == "fence").Scan(&retained); err != nil || !retained {
						t.Fatal("deletion lost immutable target or passage", err)
					}
					if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeNotSubmitted); err != nil {
						t.Fatal("parent deletion prevented settlement", err)
					}
				})
			}
		}
	})
}
