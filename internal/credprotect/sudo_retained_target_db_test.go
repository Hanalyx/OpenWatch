//go:build openwatch_adapter_fixture

package credprotect

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The wrapper rejects admission dependencies while preserving real SQL writes,
// transaction rollback, retained reads and keyring serialization.
var retainedLiveSQL = regexp.MustCompile(`(?i)\b(from|join|update|into)\s+(public\.)?(hosts|credentials|host_system_info|host_intelligence_state|host_connection_profile|credprotect_credential_classes|credprotect_classification_heads|credprotect_classification_events)\b|openwatch_sudo_(policy_guard|begin_policy_write)`)
var errRetainedRead = errors.New("AC92 injected retained read failure")

type retainedDB struct {
	TxBeginner
	corrupt       string
	denied, reads int
}

func (d *retainedDB) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := d.TxBeginner.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return retainedTx{Tx: tx, db: d}, nil
}

type retainedTx struct {
	pgx.Tx
	db *retainedDB
}
type retainedErrorRow struct{ err error }

func (r retainedErrorRow) Scan(...any) error { return r.err }
func (t retainedTx) filter(q string) (string, error) {
	if retainedLiveSQL.MatchString(q) {
		t.db.denied++
		return q, errors.New("AC92 admission lookup during recorded operation")
	}
	if t.db.corrupt == "scope-fk" && strings.Contains(q, "SELECT id, identity_id, class, username, credential_id") {
		q = strings.Replace(q, "SELECT id, identity_id, class,", "SELECT id, 'ffffffff-ffff-4fff-8fff-ffffffffffff'::uuid, class,", 1)
	}
	if strings.Contains(q, "SELECT COALESCE(binding_version,0),") {
		t.db.reads++
		switch t.db.corrupt {
		case "read-error":
			return q, errRetainedRead
		case "missing":
			return q, pgx.ErrNoRows
		case "port":
			q = strings.Replace(q, "COALESCE(bound_port,0)", "0", 1)
		case "root":
			q = strings.Replace(q, "COALESCE(bound_root_id,'00000000-0000-0000-0000-000000000000'::uuid)", "'00000000-0000-0000-0000-000000000000'::uuid", 1)
		case "version":
			q = strings.Replace(q, "COALESCE(binding_version,0)", "2", 1)
		}
	}
	return q, nil
}
func (t retainedTx) QueryRow(ctx context.Context, q string, args ...any) pgx.Row {
	q, err := t.filter(q)
	if err != nil {
		return retainedErrorRow{err}
	}
	return t.Tx.QueryRow(ctx, q, args...)
}
func (t retainedTx) Query(ctx context.Context, q string, args ...any) (pgx.Rows, error) {
	q, err := t.filter(q)
	if err != nil {
		return nil, err
	}
	return t.Tx.Query(ctx, q, args...)
}
func (t retainedTx) Exec(ctx context.Context, q string, args ...any) (pgconn.CommandTag, error) {
	q, err := t.filter(q)
	if err != nil {
		return pgconn.CommandTag{}, err
	}
	return t.Tx.Exec(ctx, q, args...)
}
func retainedStore(sf *sudoFixture, d *retainedDB) *Store {
	return New(d, WithClock(sf.f.clock), WithProcesses(sf.f.procs))
}
func retainedSeedLookups(t *testing.T, sf *sudoFixture) {
	t.Helper()
	ctx := boundedCtx(t)
	for _, q := range []string{
		`INSERT INTO host_system_info(host_id,os_name) VALUES($1,'retained-fixture')`,
		`INSERT INTO host_intelligence_state(host_id,snapshot,collected_at) VALUES($1,'{}',clock_timestamp())`,
		`INSERT INTO host_connection_profile(host_id,sudo_mode) VALUES($1,'password')`,
	} {
		if _, err := fixtureMaintenanceExec(ctx, sf.f.pool, q, sf.host); err != nil {
			t.Fatal("seed live lookup", err)
		}
	}
}
func retainedFixture(t *testing.T) (*sudoFixture, SudoProfileReference, Submission, recordedBinding) {
	t.Helper()
	sf := newSudoFixture(t)
	retainedSeedLookups(t, sf)
	sf.f.confirm(sf.host, sf.auth.Account().Username())
	bindClass(t, sf.f, sf.auth.Account(), Target{Scope: ScopeLocal})
	ref := sf.issue(t)
	sub := sf.reserve(t, ref)
	b, err := readBinding(boundedCtx(t), sf.f.pool, sub.ID)
	if err != nil || b.version != 1 || b.hostRecord != sub.Identity || b.root == b.hostRecord || b.root == uuid.Nil {
		t.Fatal("retained fixture has no distinct local target", err)
	}
	for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
		if err := sf.f.StoreBase().Fence(boundedCtx(t), sub.ID, stage, sf.auth); err != nil {
			t.Fatal("initial admission control", err)
		}
	}
	return sf, ref, sub, b
}
func retainedLoss(t *testing.T, sf *sudoFixture, loss string) {
	t.Helper()
	ctx := boundedCtx(t)
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := fixtureMaintenanceExec(ctx, sf.f.pool, q, args...); err != nil {
			t.Fatal("loss setup", loss, err)
		}
	}
	switch loss {
	case "host":
		exec(`DELETE FROM hosts WHERE id=$1`, sf.host)
	case "credential":
		exec(`DELETE FROM credentials WHERE id=$1`, sf.auth.Account().credential)
	case "parents":
		retainedLoss(t, sf, "credential")
		retainedLoss(t, sf, "host")
	case "classification":
		// Model unavailable current lookup state, not a supported classification edit.
		exec(`DELETE FROM credprotect_credential_classes WHERE credential_id=$1`, sf.auth.Account().credential)
		if sf.f.count(`SELECT count(*) FROM credprotect_credential_classes WHERE credential_id=$1`, sf.auth.Account().credential) != 0 {
			t.Fatal("current classification not removed")
		}
	case "keyring-uninitialized":
		exec(`UPDATE credprotect_keyring SET initialized_at=NULL`)
	case "keyring-keys":
		exec(`DELETE FROM credprotect_fingerprint_keys`)
	case "keyring-row":
		exec(`DELETE FROM credprotect_keyring`)
	case "provider":
		path := filepath.Join(t.TempDir(), "unrelated-provider.key")
		if err := os.WriteFile(path, bytes.Repeat([]byte{0x45}, secretkey.KeySize), 0600); err != nil {
			t.Fatal(err)
		}
		if err := secretkey.LoadFromFile(path); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := secretkey.LoadFromFile(sf.f.dekPath); err != nil {
				t.Error(err)
			}
		})
		if c, err := credential.GetByIDWith(ctx, sf.f.pool, sf.auth.Account().credential); err == nil || c != nil {
			t.Fatal("damaged provider still decrypts")
		}
	case "source":
		sf.f.StoreBase().sudoSources = nil
	case "combined":
		retainedLoss(t, sf, "provider")
		retainedLoss(t, sf, "parents")
		retainedLoss(t, sf, "keyring-keys")
		retainedLoss(t, sf, "keyring-row")
		retainedLoss(t, sf, "source")
	default:
		t.Fatal("unknown retained loss")
	}
	if loss == "host" || loss == "parents" || loss == "combined" {
		for _, table := range []string{"hosts", "host_system_info", "host_intelligence_state", "host_connection_profile"} {
			key := "host_id"
			if table == "hosts" {
				key = "id"
			}
			if sf.f.count(`SELECT count(*) FROM `+pgx.Identifier{table}.Sanitize()+` WHERE `+pgx.Identifier{key}.Sanitize()+`=$1`, sf.host) != 0 {
				t.Fatal("live host lookup survives", table)
			}
		}
	}
	if loss == "credential" || loss == "parents" || loss == "combined" {
		if sf.f.count(`SELECT count(*) FROM credentials WHERE id=$1`, sf.auth.Account().credential) != 0 || sf.f.count(`SELECT count(*) FROM credprotect_credential_classes WHERE credential_id=$1`, sf.auth.Account().credential) != 0 {
			t.Fatal("live credential/class lookup survives")
		}
	}
	if loss != "classification" {
		if err := sf.f.StoreBase().Fence(ctx, sf.f.retainedSubID(t, sf), FenceSudoPrompt, sf.auth); err == nil {
			t.Fatal("lost dependency still admits")
		}
	}
}

// The fixture has one submission; querying it avoids fabricating a live target.
func (f *fixture) retainedSubID(t *testing.T, sf *sudoFixture) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := f.pool.QueryRow(boundedCtx(t), `SELECT submission_id FROM credprotect_sudo_submission_bindings WHERE profile_id IN (SELECT id FROM credprotect_sudo_profiles WHERE policy_id=(SELECT id FROM credprotect_sudo_host_policy WHERE host_id=$1))`, sf.host).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}
func wantRetainedBinding(t *testing.T, sf *sudoFixture, sub Submission, want recordedBinding) {
	t.Helper()
	got, err := readBinding(boundedCtx(t), sf.f.pool, sub.ID)
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Fatal("recorded target changed", err)
	}
}
func wantRetainedTables(t *testing.T, sf *sudoFixture, before map[string][32]byte) {
	t.Helper()
	after := sudoAcceptanceSnapshot(t, sf.f)
	for _, table := range []string{"credprotect_sudo_challenges", "credprotect_sudo_evidence", "credprotect_sudo_profiles", "credprotect_sudo_submission_bindings", "credprotect_classification_heads", "credprotect_classification_events", "credprotect_owner_registrations"} {
		if after[table] != before[table] {
			t.Error("recording changed retained table", table)
		}
	}
}

// @spec system-credential-protection
// @ac AC-92
func TestSudoRetainedOutcomeMatrix(t *testing.T) {
	t.Run("system-credential-protection/AC-92", func(t *testing.T) {
		for _, loss := range []string{"host", "credential", "parents", "classification", "keyring-uninitialized", "keyring-keys", "keyring-row", "provider", "source", "combined"} {
			for _, outcome := range []Outcome{OutcomeVerified, OutcomeRejected, OutcomeUnsuccessful, OutcomeUnknown, OutcomeAmbiguous, OutcomeUnsupportedProfile, OutcomeNotSubmitted, OutcomeLocalDecryptFailed} {
				t.Run(loss+"/"+string(outcome), func(t *testing.T) {
					sf, ref, sub, b := retainedFixture(t)
					ctx := boundedCtx(t)
					retainedLoss(t, sf, loss)
					before := sudoAcceptanceSnapshot(t, sf.f)
					db := &retainedDB{TxBeginner: sf.f.pool}
					store := retainedStore(sf, db)
					res, err := store.Settle(ctx, sub.ID, outcome)
					if err != nil || !res.Released || res.Duplicate || res.Late {
						t.Fatal("retained outcome refused or incomplete", err)
					}
					if db.denied != 0 || db.reads != 1 {
						t.Fatal("settlement consulted admission or missed retained target")
					}
					var recorded, by, ended string
					var held bool
					if err := sf.f.pool.QueryRow(ctx, `SELECT outcome,outcome_by,ended_reason,slot_held FROM credprotect_submissions WHERE id=$1`, sub.ID).Scan(&recorded, &by, &ended, &held); err != nil {
						t.Fatal(err)
					}
					if recorded != string(outcome) || by != "owner" || ended != "owner" || held {
						t.Fatal("wrong recorded outcome or release")
					}
					if sf.f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id=$1 AND identity_id<>$2`, sub.ID, b.hostRecord) != 0 {
						t.Fatal("effects escaped recorded local target")
					}
					if outcome.restrictive() {
						if sf.f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id=$1 AND identity_id=$2 AND kind='cooldown' AND expires_at >= $3`, sub.ID, b.hostRecord, sf.f.clock.Now().Add(Cooldown)) != 1 {
							t.Fatal("retained failure lost cooldown")
						}
						if len(res.Blocks) != 1 || sf.f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id=$1 AND identity_id=$2 AND kind='block' AND reason=$3`, sub.ID, b.hostRecord, string(outcome)) != 1 {
							t.Fatal("restriction redirected from recorded target")
						}
						if outcome == OutcomeAmbiguous || outcome == OutcomeUnknown {
							if sf.f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id=$1 AND kind='allowance_used'`, sub.ID) != 0 {
								t.Fatal("uncertain initial outcome spent allowance")
							}
						} else if sf.f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id=$1 AND identity_id=$2 AND kind='allowance_used'`, sub.ID, b.hostRecord) != 1 {
							t.Fatal("definite failure lost allowance")
						}
					} else if outcome == OutcomeVerified {
						if res.Recovery == uuid.Nil || sf.f.count(`SELECT count(*) FROM credprotect_recoveries WHERE submission_id=$1 AND identity_id=$2`, sub.ID, b.hostRecord) != 1 {
							t.Fatal("recovery redirected from recorded target")
						}
					} else if res.Recovery != uuid.Nil || len(res.Blocks) != 0 {
						t.Fatal("evidence-only outcome changed protection")
					}
					if outcome == OutcomeUnsupportedProfile {
						if sf.f.count(`SELECT count(*) FROM credprotect_sudo_revocations WHERE source_submission_id=$1`, sub.ID) != 1 {
							t.Fatal("retained profile violation not revoked")
						}
					} else if sudoCount(t, sf.f, "credprotect_sudo_revocations") != 0 {
						t.Fatal("nonviolation revoked profile")
					}
					wantRetainedBinding(t, sf, sub, b)
					wantRetainedTables(t, sf, before)
					after := sudoAcceptanceSnapshot(t, sf.f)
					if result, err := store.Settle(ctx, sub.ID, outcome); err != nil || !result.Duplicate {
						t.Fatal("retained duplicate refused", err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, after)
					conflicting := OutcomeNotSubmitted
					if outcome == conflicting {
						conflicting = OutcomeRejected
					}
					if result, err := store.Settle(ctx, sub.ID, conflicting); !errors.Is(err, ErrOutcomeConflict) || !reflect.DeepEqual(result, Result{}) {
						t.Fatal("conflicting retained outcome accepted", err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, after)
					actor := SudoEvidenceActor{sf.f.user, newID(), "retained source-free revocation"}
					if err := NewSudoProfileAdministrator(store).Revoke(ctx, ref.id, actor); err != nil {
						t.Fatal("source-free retained admin refused", err)
					}
					adminAfter := sudoAcceptanceSnapshot(t, sf.f)
					if err := NewSudoProfileAdministrator(store).Revoke(ctx, ref.id, actor); err != nil {
						t.Fatal(err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, adminAfter)
					if db.denied != 0 {
						t.Fatal("recording or revocation used admission")
					}
				})
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-92
func TestSudoRetainedProofMatrix(t *testing.T) {
	t.Run("system-credential-protection/AC-92", func(t *testing.T) {
		for _, loss := range []string{"parents", "classification", "keyring-uninitialized", "keyring-keys", "keyring-row", "provider", "source", "combined"} {
			for _, path := range []string{"expiry", "untransmittable", "native"} {
				t.Run(loss+"/"+path, func(t *testing.T) {
					sf := newSudoFixture(t)
					retainedSeedLookups(t, sf)
					sf.f.confirm(sf.host, sf.auth.Account().Username())
					bindClass(t, sf.f, sf.auth.Account(), Target{Scope: ScopeLocal})
					ref := sf.issue(t)
					sub := sf.reserve(t, ref)
					ctx := boundedCtx(t)
					b, err := readBinding(ctx, sf.f.pool, sub.ID)
					if err != nil {
						t.Fatal(err)
					}
					if path == "native" {
						if err := sf.f.StoreBase().Fence(ctx, sub.ID, FenceSudoLaunch, sf.auth); err != nil {
							t.Fatal(err)
						}
						sf.f.procs.kill(owner.PID)
					}
					retainedLoss(t, sf, loss)
					pause, err := sf.f.StoreBase().Pause(ctx, sub.Identity, "retained proof pause")
					if err != nil {
						t.Fatal(err)
					}
					sf.f.clock.Advance(3 * time.Hour)
					db := &retainedDB{TxBeginner: sf.f.pool}
					store := retainedStore(sf, db)
					before := sudoAcceptanceSnapshot(t, sf.f)
					var res Result
					if path == "expiry" {
						n, e := store.Expire(ctx)
						err = e
						if n != 1 {
							t.Fatal("retained expiry count", n)
						}
					} else if path == "native" {
						res, err = store.ReleaseIfTerminated(ctx, sub.ID)
					} else {
						res, err = store.ReleaseIfUntransmittable(ctx, sub.ID)
					}
					if err != nil || db.denied != 0 || db.reads != 1 {
						t.Fatal("retained proof depends on admission", err)
					}
					var recorded, by string
					var ended *string
					var held bool
					if err := sf.f.pool.QueryRow(ctx, `SELECT outcome,outcome_by,ended_reason,slot_held FROM credprotect_submissions WHERE id=$1`, sub.ID).Scan(&recorded, &by, &ended, &held); err != nil {
						t.Fatal(err)
					}
					wantBy := "expiry"
					if path == "native" {
						wantBy = "termination"
					}
					if recorded != "unknown" || by != wantBy {
						t.Fatal("proof lost restrictive unknown")
					}
					if path == "expiry" {
						if !held || ended != nil {
							t.Fatal("expiry freed unresolved slot")
						}
					} else if held || ended == nil || *ended != map[string]string{"native": "termination", "untransmittable": "untransmittable"}[path] || !res.Released {
						t.Fatal("proof did not release exact submission")
					}
					if sf.f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id=$1 AND identity_id=$2 AND kind='block'`, sub.ID, b.hostRecord) != 1 {
						t.Fatal("proof redirected restriction")
					}
					wantRetainedBinding(t, sf, sub, b)
					wantRetainedTables(t, sf, before)
					after := sudoAcceptanceSnapshot(t, sf.f)
					switch path {
					case "expiry":
						n, e := store.Expire(ctx)
						if e != nil || n != 0 {
							t.Fatal("expiry duplicate", e)
						}
					case "native":
						r, e := store.ReleaseIfTerminated(ctx, sub.ID)
						if e != nil || r.Released {
							t.Fatal("native duplicate", e)
						}
					case "untransmittable":
						r, e := store.ReleaseIfUntransmittable(ctx, sub.ID)
						if e != nil || r.Released {
							t.Fatal("proof duplicate", e)
						}
					}
					wantSudoAcceptanceSnapshot(t, sf.f, after)
					if path == "native" {
						if sf.f.count(`SELECT count(*) FROM credprotect_termination_proofs WHERE submission_id=$1 AND owner_registration_id=$2 AND source='native_proc'`, sub.ID, owner.Registration) != 1 {
							t.Fatal("native proof lost registration")
						}
					} else if path == "untransmittable" && sf.f.count(`SELECT count(*) FROM credprotect_untransmittable_proofs WHERE submission_id=$1`, sub.ID) != 1 {
						t.Fatal("untransmittable proof missing")
					}
					r, e := store.Settle(ctx, sub.ID, OutcomeUnsupportedProfile)
					if path == "native" {
						if !errors.Is(e, ErrOutcomeConflict) || !reflect.DeepEqual(r, Result{}) {
							t.Fatal("native terminal outcome was replaced", e)
						}
						wantSudoAcceptanceSnapshot(t, sf.f, after)
						if sudoCount(t, sf.f, "credprotect_sudo_revocations") != 0 {
							t.Fatal("conflicting native report revoked profile")
						}
					} else {
						if e != nil || !r.Late {
							t.Fatal("late stored outcome refused after expiry", e)
						}
						if sudoCount(t, sf.f, "credprotect_sudo_revocations") != 1 {
							t.Fatal("late retained violation not revoked")
						}
					}
					wantRetainedTables(t, sf, before)
					if sf.f.count(`SELECT count(*) FROM credprotect_restrictions WHERE id=$1 AND ended_at IS NULL`, pause) != 1 {
						t.Fatal("proof or late settlement lifted retained pause")
					}
					if db.denied != 0 {
						t.Fatal("late settlement used admission")
					}
				})
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-92
func TestSudoRetainedIntegrityRollback(t *testing.T) {
	t.Run("system-credential-protection/AC-92", func(t *testing.T) {
		for _, fault := range []string{"root", "port", "version", "read-error", "missing", "scope-fk"} {
			for _, path := range []string{"violation", "verified", "expiry", "untransmittable", "native"} {
				t.Run(fault+"/"+path, func(t *testing.T) {
					sf := newSudoFixture(t)
					sub := sf.reserve(t, sf.issue(t))
					ctx := boundedCtx(t)
					if path == "native" {
						if err := sf.f.StoreBase().Fence(ctx, sub.ID, FenceSudoLaunch, sf.auth); err != nil {
							t.Fatal(err)
						}
						sf.f.procs.kill(owner.PID)
					}
					if path == "expiry" || path == "untransmittable" {
						sf.f.clock.Advance(3 * time.Hour)
					}
					before := sudoAcceptanceSnapshot(t, sf.f)
					db := &retainedDB{TxBeginner: sf.f.pool, corrupt: fault}
					store := retainedStore(sf, db)
					op := func() (Result, error) {
						switch path {
						case "violation":
							return store.Settle(ctx, sub.ID, OutcomeUnsupportedProfile)
						case "verified":
							return store.Settle(ctx, sub.ID, OutcomeVerified)
						case "untransmittable":
							return store.ReleaseIfUntransmittable(ctx, sub.ID)
						case "native":
							return store.ReleaseIfTerminated(ctx, sub.ID)
						default:
							n, err := store.Expire(ctx)
							if n != 0 && err != nil {
								t.Error("failed expiry returned usable count")
							}
							return Result{}, err
						}
					}
					res, err := op()
					want := ErrAccountBindingMissing
					if fault == "read-error" {
						want = errRetainedRead
					}
					matches := errors.Is(err, want)
					if fault == "missing" {
						matches = errors.Is(err, pgx.ErrNoRows)
					}
					if fault == "scope-fk" {
						var pe *pgconn.PgError
						matches = errors.As(err, &pe) && pe.Code == "23503"
					}
					if !matches || !reflect.DeepEqual(res, Result{}) || db.reads != 1 || db.denied != 0 {
						t.Fatalf("retained integrity failure did not refuse atomically: %v", err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, before)
					db.corrupt = ""
					if _, err := op(); err != nil {
						t.Fatal("restored retained integrity control", err)
					}
					if reflect.DeepEqual(sudoAcceptanceSnapshot(t, sf.f), before) {
						t.Fatal("restored control did not commit")
					}
				})
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-92
func TestSudoRetainedPolicyGuardIndependence(t *testing.T) {
	t.Run("system-credential-protection/AC-92", func(t *testing.T) {
		for _, path := range []string{"settle", "expiry", "untransmittable", "native", "admin"} {
			t.Run(path, func(t *testing.T) {
				sf := newSudoFixture(t)
				ref := sf.issue(t)
				sub := sf.reserve(t, ref)
				ctx := boundedCtx(t)
				if path == "native" {
					sf.f.procs.kill(owner.PID)
				}
				if path == "expiry" || path == "untransmittable" {
					sf.f.clock.Advance(3 * time.Hour)
				}
				hold := sf.f.holdTx(ctx, `SELECT openwatch_sudo_policy_guard($1,true)`, sf.host)
				defer hold.release(ctx)
				config := sf.f.pool.Config().Copy()
				config.MaxConns = 1
				config.MinConns = 0
				pool, err := pgxpool.NewWithConfig(ctx, config)
				if err != nil {
					t.Fatal(err)
				}
				defer pool.Close()
				db := &retainedDB{TxBeginner: pool}
				store := retainedStore(sf, db)
				wait, cancel := context.WithTimeout(ctx, 2*time.Second)
				defer cancel()
				switch path {
				case "settle":
					_, err = store.Settle(wait, sub.ID, OutcomeUnsupportedProfile)
				case "expiry":
					_, err = store.Expire(wait)
				case "untransmittable":
					_, err = store.ReleaseIfUntransmittable(wait, sub.ID)
				case "native":
					_, err = store.ReleaseIfTerminated(wait, sub.ID)
				case "admin":
					err = NewSudoProfileAdministrator(store).Revoke(wait, ref.id, SudoEvidenceActor{sf.f.user, newID(), "guard-independent restriction"})
				}
				if err != nil || db.denied != 0 {
					t.Fatal("recorded operation blocked on live policy guard or lookup", err)
				}
			})
		}
	})
}
