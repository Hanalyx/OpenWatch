package credprotect

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// sudoAcceptanceSnapshot includes every protection table and live policy source.
// Hash rows in memory so assertion failures cannot disclose stored secrets.
func sudoAcceptanceSnapshot(t *testing.T, f *fixture) map[string][32]byte {
	t.Helper()
	ctx := boundedCtx(t)
	rows, err := f.pool.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname='public'
		AND (tablename LIKE 'credprotect_%' OR tablename IN
		('hosts','credentials','host_system_info','host_intelligence_state','host_connection_profile')) ORDER BY tablename`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	out := make(map[string][32]byte, len(tables))
	for _, name := range tables {
		var data []byte
		if err := f.pool.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]')::text
			FROM `+pgx.Identifier{name}.Sanitize()+` r`).Scan(&data); err != nil {
			t.Fatal(err)
		}
		out[name] = sha256.Sum256(data)
	}
	return out
}

func wantSudoAcceptanceSnapshot(t *testing.T, f *fixture, before map[string][32]byte) {
	t.Helper()
	after := sudoAcceptanceSnapshot(t, f)
	if !reflect.DeepEqual(before, after) {
		for name, digest := range before {
			if after[name] != digest {
				t.Errorf("atomic operation changed %s", name)
			}
		}
		if len(before) != len(after) {
			t.Error("atomic operation changed table set")
		}
	}
}

func sudoAtomicFixture(t *testing.T, expired bool) (*sudoFixture, Submission) {
	t.Helper()
	sf := newSudoFixture(t)
	sub := sf.reserve(t, sf.issue(t))
	ctx := boundedCtx(t)
	// Keep a nonempty, unrelated proof graph to detect collateral changes.
	proofAuth := accountAuth(t, sf.f, sf.f.host(), "proof-owner", "proof-fixture-password")
	proof := boundReserve(t, sf.f, proofAuth, KindVerification)
	sf.f.clock.Advance(2 * time.Minute)
	if _, err := sf.f.StoreBase().ReleaseIfUntransmittable(ctx, proof.ID); err != nil {
		t.Fatal(err)
	}
	if sudoCount(t, sf.f, "credprotect_untransmittable_proofs") != 1 {
		t.Fatal("proof preservation control did not create a proof")
	}
	if expired {
		sf.f.clock.Advance(3 * time.Hour)
		if n, err := sf.f.StoreBase().Expire(ctx); err != nil || n != 1 {
			t.Fatalf("expiry control: count=%d error=%v", n, err)
		}
	}
	if _, err := sf.f.StoreBase().Pause(ctx, sub.Identity, "pre-existing atomicity protection"); err != nil {
		t.Fatal(err)
	}
	return sf, sub
}

func wantSudoViolationCommitted(t *testing.T, sf *sudoFixture, sub Submission, expired bool) {
	t.Helper()
	ctx := boundedCtx(t)
	var outcome, by, ended string
	var late *string
	var held bool
	if err := sf.f.pool.QueryRow(ctx, `SELECT outcome,outcome_by,late_outcome,slot_held,ended_reason
		FROM credprotect_submissions WHERE id=$1`, sub.ID).Scan(&outcome, &by, &late, &held, &ended); err != nil {
		t.Fatal(err)
	}
	if held || ended != "owner" || (!expired && (outcome != "unsupported_profile" || by != "owner" || late != nil)) ||
		(expired && (outcome != "unknown" || by != "expiry" || late == nil || *late != "unsupported_profile")) {
		t.Fatal("settlement did not retain the expected outcome and release")
	}
	var linked bool
	if err := sf.f.pool.QueryRow(ctx, `SELECT count(*)=1 AND bool_and(g.epoch=2 AND g.last_event_id=r.id
		AND r.from_epoch=1 AND r.to_epoch=2 AND r.evidence_id=b.evidence_id)
		FROM credprotect_sudo_revocations r JOIN credprotect_sudo_account_gates g ON g.id=r.gate_id
		JOIN credprotect_sudo_submission_bindings b ON b.submission_id=r.source_submission_id
		WHERE r.source_submission_id=$1`, sub.ID).Scan(&linked); err != nil || !linked {
		t.Fatalf("violation event/epoch association was not committed: %v", err)
	}
	var effects, pauses int
	if err := sf.f.pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_restrictions
		WHERE submission_id=$1 AND reason='unsupported_profile' AND kind IN ('block','cooldown','allowance_used')`, sub.ID).Scan(&effects); err != nil {
		t.Fatal(err)
	}
	if err := sf.f.pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_restrictions
		WHERE identity_id=$1 AND kind='pause' AND ended_at IS NULL`, sub.Identity).Scan(&pauses); err != nil {
		t.Fatal(err)
	}
	if effects != 3 || pauses != 1 {
		t.Fatalf("violation effects=%d retained pauses=%d", effects, pauses)
	}
}

// @spec system-credential-protection
// @ac AC-90
func TestSudoAtomicFailureWrites(t *testing.T) {
	t.Run("system-credential-protection/AC-90", func(t *testing.T) {
		for _, expired := range []bool{false, true} {
			for _, point := range []struct{ name, table, event, condition string }{
				{"outcome", "credprotect_submissions", "UPDATE", "NEW.outcome IS DISTINCT FROM OLD.outcome OR NEW.late_outcome IS DISTINCT FROM OLD.late_outcome"},
				{"release", "credprotect_submissions", "UPDATE", "OLD.slot_held AND NOT NEW.slot_held"},
				{"event", "credprotect_sudo_revocations", "INSERT", "true"},
				{"epoch", "credprotect_sudo_account_gates", "UPDATE", "NEW.epoch<>OLD.epoch"},
				{"block", "credprotect_restrictions", "INSERT", "NEW.kind='block'"},
				{"cooldown", "credprotect_restrictions", "INSERT", "NEW.kind='cooldown'"},
				{"allowance", "credprotect_restrictions", "INSERT", "NEW.kind='allowance_used'"},
			} {
				t.Run(fmt.Sprintf("expired_%v/%s", expired, point.name), func(t *testing.T) {
					sf, sub := sudoAtomicFixture(t, expired)
					ctx := boundedCtx(t)
					before := sudoAcceptanceSnapshot(t, sf.f)
					if _, err := sf.f.pool.Exec(ctx, `CREATE FUNCTION ac90_fault() RETURNS trigger LANGUAGE plpgsql AS
						'BEGIN RAISE EXCEPTION ''AC90 injected write fault''; END'`); err != nil {
						t.Fatal(err)
					}
					if _, err := sf.f.pool.Exec(ctx, `CREATE TRIGGER aa_ac90_fault BEFORE `+point.event+` ON `+
						pgx.Identifier{point.table}.Sanitize()+` FOR EACH ROW WHEN (`+point.condition+`) EXECUTE FUNCTION ac90_fault()`); err != nil {
						t.Fatal(err)
					}
					res, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile)
					var pgerr *pgconn.PgError
					if !errors.As(err, &pgerr) || pgerr.Message != "AC90 injected write fault" || !reflect.DeepEqual(res, Result{}) {
						t.Fatalf("write fault not reached or returned success: point=%s error=%v", point.name, err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, before)
					if _, err := sf.f.pool.Exec(ctx, `DROP TRIGGER aa_ac90_fault ON `+pgx.Identifier{point.table}.Sanitize()); err != nil {
						t.Fatal(err)
					}
					if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile); err != nil {
						t.Fatal("control after fault removal", err)
					}
					wantSudoViolationCommitted(t, sf, sub, expired)
					after := sudoAcceptanceSnapshot(t, sf.f)
					if res, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile); err != nil || !res.Duplicate {
						t.Fatalf("retry was not idempotent: %v", err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, after)
					for _, table := range []string{"credprotect_untransmittable_proofs", "credprotect_termination_proofs", "credprotect_owner_registrations"} {
						if after[table] != before[table] {
							t.Fatalf("settlement damaged retained %s", table)
						}
					}
				})
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-90
func TestSudoAtomicCommitFailures(t *testing.T) {
	t.Run("system-credential-protection/AC-90", func(t *testing.T) {
		for _, expired := range []bool{false, true} {
			for _, committed := range []bool{false, true} {
				t.Run(fmt.Sprintf("expired_%v/committed_%v", expired, committed), func(t *testing.T) {
					sf, sub := sudoAtomicFixture(t, expired)
					ctx := context.Background()
					before := sudoAcceptanceSnapshot(t, sf.f)
					broken := New(commitFault{pool: sf.f.pool, afterCommit: committed}, WithClock(sf.f.clock))
					if res, err := broken.Settle(ctx, sub.ID, OutcomeUnsupportedProfile); err == nil || !reflect.DeepEqual(res, Result{}) {
						t.Fatal("commit fault returned a usable result")
					}
					if committed {
						wantSudoViolationCommitted(t, sf, sub, expired)
					} else {
						wantSudoAcceptanceSnapshot(t, sf.f, before)
					}
					afterFault := sudoAcceptanceSnapshot(t, sf.f)
					res, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile)
					if err != nil || res.Duplicate != committed {
						t.Fatalf("commit retry: committed=%v duplicate=%v error=%v", committed, res.Duplicate, err)
					}
					if committed {
						wantSudoAcceptanceSnapshot(t, sf.f, afterFault)
					}
					wantSudoViolationCommitted(t, sf, sub, expired)
					after := sudoAcceptanceSnapshot(t, sf.f)
					if res, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile); err != nil || !res.Duplicate {
						t.Fatalf("second commit retry was not a duplicate: %v", err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, after)
				})
			}
		}
	})
}
