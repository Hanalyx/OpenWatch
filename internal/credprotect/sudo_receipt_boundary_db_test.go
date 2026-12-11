//go:build openwatch_adapter_fixture

package credprotect

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/google/uuid"
)

func sudoBoundaryReceipt(t *testing.T, sf *sudoFixture, c SudoValidationChallenge) sudoReceipt {
	t.Helper()
	var envelope struct{ Receipt sudoReceipt }
	if err := json.Unmarshal(sf.artifact(c), &envelope); err != nil {
		t.Fatal(err)
	}
	return envelope.Receipt
}

// Change one public context field at a time, including every nested descriptor
// and actor field. A new unsupported type must extend this independent matrix.
func sudoBoundaryChange(t *testing.T, value reflect.Value) {
	t.Helper()
	switch v := value.Interface().(type) {
	case uuid.UUID:
		value.Set(reflect.ValueOf(newID()))
	case [32]byte:
		v[0] ^= 1
		value.Set(reflect.ValueOf(v))
	case time.Time:
		value.Set(reflect.ValueOf(v.Add(time.Microsecond)))
	case string:
		value.SetString(v + "-changed")
	case SudoPurpose:
		value.SetString(string(SudoCommand))
	case int64:
		value.SetInt(v + 1)
	case uint16:
		value.SetUint(uint64(v) + 1)
	default:
		t.Fatalf("unhandled receipt context type %T", v)
	}
}

// @spec system-credential-protection
// @ac AC-84
func TestSudoReceiptAuthenticatedContextMatrix(t *testing.T) {
	t.Run("system-credential-protection/AC-84", func(t *testing.T) {
		sf := newSudoFixture(t)
		c := sf.begin(t)
		before := sudoAcceptanceSnapshot(t, sf.f)
		original := sudoBoundaryReceipt(t, sf, c)
		contextType := reflect.TypeOf(original.Context)
		for index := 0; index < contextType.NumField(); index++ {
			field := contextType.Field(index)
			fields := []int{-1}
			if field.Type == reflect.TypeOf(SudoDescriptor{}) || field.Type == reflect.TypeOf(SudoEvidenceActor{}) {
				fields = nil
				for i := 0; i < field.Type.NumField(); i++ {
					fields = append(fields, i)
				}
			}
			for _, nested := range fields {
				name := field.Name
				if nested >= 0 {
					name += "/" + field.Type.Field(nested).Name
				}
				t.Run(name, func(t *testing.T) {
					r := original
					value := reflect.ValueOf(&r.Context).Elem().Field(index)
					if nested >= 0 {
						value = value.Field(nested)
					}
					sudoBoundaryChange(t, value)
					if reflect.DeepEqual(r.Context, original.Context) {
						t.Fatal("receipt substitution fixture did not change context")
					}
					if ref, err := sf.issuer.Commit(boundedCtx(t), c, signedFixtureReceipt(r)); !errors.Is(err, ErrSudoEvidenceInvalid) || ref != (SudoProfileReference{}) {
						t.Fatalf("authenticated receipt mismatch accepted: %v", err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, before)
				})
			}
		}
		if ref, err := sf.issuer.Commit(boundedCtx(t), c, sf.artifact(c)); err != nil || ref.id == uuid.Nil {
			t.Fatal("matching authenticated receipt control", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-84
func TestSudoReceiptRawArtifactAndClaims(t *testing.T) {
	t.Run("system-credential-protection/AC-84", func(t *testing.T) {
		sf := newSudoFixture(t)
		c := sf.begin(t)
		before := sudoAcceptanceSnapshot(t, sf.f)
		for _, raw := range [][]byte{nil, []byte(`{"InvokingUser":true,"PasswordTries":1}`), []byte(`{"Receipt":{},"MAC":"AAAA"}`), jsonBytes(struct {
			Receipt sudoReceipt
			MAC     []byte
		}{sudoBoundaryReceipt(t, sf, c), []byte("forged authentication")})} {
			if ref, err := sf.issuer.Commit(boundedCtx(t), c, raw); !errors.Is(err, ErrSudoEvidenceInvalid) || ref != (SudoProfileReference{}) {
				t.Fatalf("unauthenticated raw claims issued evidence: %v", err)
			}
			wantSudoAcceptanceSnapshot(t, sf.f, before)
		}
		for name, change := range map[string]func(*sudoReceipt){
			"no-proof": func(r *sudoReceipt) { r.Proof = nil }, "oversized-proof": func(r *sudoReceipt) { r.Proof = make([]byte, 4097) },
			"coverage": func(r *sudoReceipt) { r.Coverage = "" }, "invoking-user": func(r *sudoReceipt) { r.InvokingUser = false },
			"password-tries": func(r *sudoReceipt) { r.PasswordTries = 2 }, "PAM-failures": func(r *sudoReceipt) { r.MaxPAMFailures = 2 },
			"before-start":         func(r *sudoReceipt) { r.ValidatedAt = r.ValidatedAt.Add(-time.Microsecond) },
			"at-challenge-end":     func(r *sudoReceipt) { r.ValidatedAt = r.Context.NotAfter },
			"future-validation":    func(r *sudoReceipt) { r.ValidatedAt = r.ValidatedAt.Add(time.Microsecond) },
			"expiry-equality":      func(r *sudoReceipt) { r.ExpiresAt = r.ValidatedAt },
			"lifetime":             func(r *sudoReceipt) { r.ExpiresAt = r.ExpiresAt.Add(time.Microsecond) },
			"validation-precision": func(r *sudoReceipt) { r.ValidatedAt = r.ValidatedAt.Add(time.Nanosecond) },
			"expiry-precision":     func(r *sudoReceipt) { r.ExpiresAt = r.ExpiresAt.Add(time.Nanosecond) },
		} {
			t.Run(name, func(t *testing.T) {
				r := sudoBoundaryReceipt(t, sf, c)
				change(&r)
				if ref, err := sf.issuer.Commit(boundedCtx(t), c, signedFixtureReceipt(r)); !errors.Is(err, ErrSudoEvidenceInvalid) || ref != (SudoProfileReference{}) {
					t.Fatalf("invalid authenticated receipt claims accepted: %v", err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
			})
		}
		if _, err := sf.issuer.Commit(boundedCtx(t), c, sf.artifact(c)); err != nil {
			t.Fatal("valid raw artifact control", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-84
func TestSudoReceiptBeginCommitInterveningChanges(t *testing.T) {
	t.Run("system-credential-protection/AC-84", func(t *testing.T) {
		for _, change := range []string{"host-login", "host-address", "host-port", "credential-login", "source-withdrawn", "source-replaced", "account-epoch", "policy-epoch"} {
			t.Run(change, func(t *testing.T) {
				sf := newSudoFixture(t)
				ctx := boundedCtx(t)
				seed := sf.issue(t)
				c := sf.begin(t)
				want := ErrAccountSnapshotChanged
				switch change {
				case "host-login":
					if _, err := sf.f.pool.Exec(ctx, `UPDATE hosts SET username='changed' WHERE id=$1`, sf.host); err != nil {
						t.Fatal(err)
					}
				case "host-address":
					if _, err := sf.f.pool.Exec(ctx, `UPDATE hosts SET ip_address='192.0.2.99'::inet WHERE id=$1`, sf.host); err != nil {
						t.Fatal(err)
					}
				case "host-port":
					if _, err := sf.f.pool.Exec(ctx, `UPDATE hosts SET port=2222 WHERE id=$1`, sf.host); err != nil {
						t.Fatal(err)
					}
				case "credential-login":
					if _, err := sf.f.pool.Exec(ctx, `UPDATE credentials SET username='changed' WHERE id=$1`, sf.auth.Account().credential); err != nil {
						t.Fatal(err)
					}
				case "source-withdrawn":
					sf.f.StoreBase().sudoSources = nil
					want = ErrSudoEvidenceUnavailable
				case "source-replaced":
					source := *sf.issuer.source
					sf.f.StoreBase().sudoSources = map[string]*sudoSource{sudoSourceKey(source.id, source.version): &source}
					want = ErrSudoEvidenceUnavailable
				case "account-epoch":
					if err := NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, seed.id, SudoEvidenceActor{sf.f.user, newID(), "between Begin and Commit"}); err != nil {
						t.Fatal(err)
					}
					want = ErrSudoProfileStale
				case "policy-epoch":
					if err := connprofile.NewStore(sf.f.pool).RecordSudoMode(ctx, sf.host, connprofile.SudoPassword); err != nil {
						t.Fatal(err)
					}
					want = ErrSudoProfileStale
				}
				before := sudoAcceptanceSnapshot(t, sf.f)
				if ref, err := sf.issuer.Commit(ctx, c, sf.artifact(c)); !errors.Is(err, want) || ref != (SudoProfileReference{}) {
					t.Fatalf("intervening change rebased receipt: want %v got %v", want, err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
				if sudoCount(t, sf.f, "credprotect_sudo_profiles") != 1 || sudoCount(t, sf.f, "credprotect_sudo_evidence") != 1 {
					t.Fatal("failed issuance left a partial receipt or revision")
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-84
func TestSudoReceiptRetriesPreserveEveryRow(t *testing.T) {
	t.Run("system-credential-protection/AC-84", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		r := sudoBoundaryRequest(sf)
		c, err := sf.issuer.Begin(ctx, r)
		if err != nil {
			t.Fatal(err)
		}
		before := sudoAcceptanceSnapshot(t, sf.f)
		sf.f.clock.Advance(30 * time.Second)
		if got, err := sf.issuer.Begin(ctx, r); err != nil || !reflect.DeepEqual(got, c) {
			t.Fatal("Begin retry changed sealed context", err)
		}
		wantSudoAcceptanceSnapshot(t, sf.f, before)
		changed := r
		changed.Actor.Basis = "changed same action"
		if got, err := sf.issuer.Begin(ctx, changed); !errors.Is(err, ErrSudoEvidenceConflict) || !reflect.DeepEqual(got, SudoValidationChallenge{}) {
			t.Fatalf("changed Begin retry rebased: %v", err)
		}
		wantSudoAcceptanceSnapshot(t, sf.f, before)
		raw := sf.artifact(c)
		ref, err := sf.issuer.Commit(ctx, c, raw)
		if err != nil {
			t.Fatal(err)
		}
		before = sudoAcceptanceSnapshot(t, sf.f)
		for _, advance := range []time.Duration{time.Minute, 2 * time.Hour} {
			sf.f.clock.Advance(advance)
			if got, err := sf.issuer.Commit(ctx, c, raw); err != nil || got != ref {
				t.Fatal("same-artifact acknowledgment refused or replaced reference", err)
			}
			wantSudoAcceptanceSnapshot(t, sf.f, before)
			if got, err := sf.issuer.Begin(ctx, r); !errors.Is(err, ErrSudoEvidenceInvalid) || !reflect.DeepEqual(got, SudoValidationChallenge{}) {
				t.Fatalf("expired Begin reopened issuance window: %v", err)
			}
			wantSudoAcceptanceSnapshot(t, sf.f, before)
		}
		// Whitespace preserves authenticated receipt claims but changes raw bytes.
		for _, changedRaw := range [][]byte{append(append([]byte(nil), raw...), byte(' ')), signedFixtureReceipt(func() sudoReceipt {
			v := sudoBoundaryReceipt(t, sf, c)
			v.Proof = []byte("changed authenticated proof")
			return v
		}())} {
			if got, err := sf.issuer.Commit(ctx, c, changedRaw); !errors.Is(err, ErrSudoEvidenceConflict) || got != (SudoProfileReference{}) {
				t.Fatalf("changed raw retry acknowledged: %v", err)
			}
			wantSudoAcceptanceSnapshot(t, sf.f, before)
		}
		if got, err := sf.f.StoreBase().Reserve(ctx, sudoMatrixRequest(sf, ref)); !errors.Is(err, ErrSudoProfileStale) || got.ID != uuid.Nil {
			t.Fatalf("acknowledgment revived expired authority: %v", err)
		}
		wantSudoAcceptanceSnapshot(t, sf.f, before)
	})
}

// @spec system-credential-protection
// @ac AC-84
func TestSudoReceiptIssuanceDeadlineMatrix(t *testing.T) {
	t.Run("system-credential-protection/AC-84", func(t *testing.T) {
		for _, point := range []string{"no-wait-equal", "no-wait-later", "guard", "host", "credential", "gate", "challenge", "evidence-write", "profile-write"} {
			windows := []string{"control", "late"}
			if point == "no-wait-equal" || point == "no-wait-later" {
				windows = []string{"late"}
			}
			for _, window := range windows {
				t.Run(point+"/"+window, func(t *testing.T) {
					sf := newSudoFixture(t)
					ctx := boundedCtx(t)
					c := sf.begin(t)
					before := sudoAcceptanceSnapshot(t, sf.f)
					var hold *lockHolder
					relation := ""
					switch point {
					case "guard":
						hold = sf.f.holdTx(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, sf.host)
					case "host":
						hold = sf.f.holdTx(ctx, `SELECT id FROM hosts WHERE id=$1 FOR UPDATE`, sf.host)
					case "credential":
						hold = sf.f.holdTx(ctx, `SELECT id FROM credentials WHERE id=$1 FOR UPDATE`, sf.auth.Account().credential)
					case "gate":
						hold = sf.f.holdTx(ctx, `SELECT id FROM credprotect_sudo_account_gates WHERE id=$1 FOR UPDATE`, c.context.GateID)
					case "challenge":
						hold = sf.f.holdTx(ctx, `SELECT id FROM credprotect_sudo_challenges WHERE id=$1 FOR UPDATE`, c.id)
					case "evidence-write":
						hold = sf.f.holdTx(ctx, `LOCK TABLE credprotect_sudo_evidence IN SHARE MODE`)
						relation = "credprotect_sudo_evidence"
					case "profile-write":
						hold = sf.f.holdTx(ctx, `LOCK TABLE credprotect_sudo_profiles IN SHARE MODE`)
						relation = "credprotect_sudo_profiles"
					case "no-wait-equal":
						sf.f.clock.Advance(time.Minute)
					case "no-wait-later":
						sf.f.clock.Advance(time.Minute + time.Microsecond)
					}
					var ref SudoProfileReference
					done := make(chan error, 1)
					go func() { var err error; ref, err = sf.issuer.Commit(ctx, c, sf.artifact(c)); done <- err }()
					if hold != nil {
						hold.awaitWaiter(ctx, relation, time.Now().Add(15*time.Second), done)
						if window == "late" {
							sf.f.clock.Advance(time.Minute + time.Microsecond)
						}
						hold.release(ctx)
					}
					err := receive(t, ctx, done)
					if window == "control" {
						if err != nil || ref.id == uuid.Nil {
							t.Fatal("same-lock issuance control refused", err)
						}
						return
					}
					if !errors.Is(err, ErrSudoEvidenceInvalid) || ref != (SudoProfileReference{}) {
						t.Fatalf("issuance crossed deadline but committed: %v", err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, before)
				})
			}
		}
	})
}
