//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

func sudoMatrixRequest(sf *sudoFixture, ref SudoProfileReference) Request {
	return Request{Authentication: sf.auth, Kind: KindVerification, Stage: "sudo", Owner: owner,
		TTL: 2 * time.Hour, Sudo: &SudoAdmission{ref, sf.descriptor}}
}

// @spec system-credential-protection
// @ac AC-85
func TestSudoAdmissionRejectsMislabeledReservation(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		for _, label := range []string{"ssh", "SUDO", "other"} {
			t.Run(label, func(t *testing.T) {
				sf := newSudoFixture(t)
				request := sudoMatrixRequest(sf, sf.issue(t))
				request.Stage = label
				before := sudoAcceptanceSnapshot(t, sf.f)
				if sub, err := sf.f.StoreBase().Reserve(boundedCtx(t), request); !errors.Is(err, ErrSudoProfileUnavailable) || sub.ID != uuid.Nil {
					t.Fatalf("sudo evidence admitted under non-sudo reservation stage %q: %v", label, err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
				request.Stage = "sudo"
				if _, err := sf.f.StoreBase().Reserve(boundedCtx(t), request); err != nil {
					t.Fatal("matching-stage control", err)
				}
			})
		}
	})
}

// This is a schema-valid row the pre-correction Reserve could create. Keep it
// as retained legacy data so the fence check is tested independently of Reserve.
func sudoMislabeledBoundSubmission(t *testing.T, sf *sudoFixture, ref SudoProfileReference) Submission {
	t.Helper()
	ctx := boundedCtx(t)
	sub := boundReserve(t, sf.f, sf.auth, KindVerification)
	if err := sf.f.StoreBase().inTx(ctx, func(tx pgx.Tx) error {
		p, err := readSudoProfile(ctx, tx, ref.id)
		if err != nil {
			return err
		}
		return bindSudoSubmission(ctx, tx, sub.ID, p)
	}); err != nil {
		t.Fatal("retained mislabeled-row setup", err)
	}
	return sub
}

// @spec system-credential-protection
// @ac AC-85
func TestSudoAdmissionRejectsMislabeledFence(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
			t.Run(string(stage), func(t *testing.T) {
				sf := newSudoFixture(t)
				sub := sudoMislabeledBoundSubmission(t, sf, sf.issue(t))
				before := sudoAcceptanceSnapshot(t, sf.f)
				if err := sf.f.StoreBase().Fence(boundedCtx(t), sub.ID, stage, sf.auth); !errors.Is(err, ErrSudoProfileUnavailable) {
					t.Fatalf("mislabeled SSH reservation passed sudo fence %s: %v", stage, err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-85
func TestSudoAdmissionStageControls(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		ctx := context.Background()
		sf := newSudoFixture(t)
		ssh := boundReserve(t, sf.f, sf.auth, KindVerification)
		if err := sf.f.StoreBase().Fence(ctx, ssh.ID, FenceSSHPassword, sf.auth); err != nil {
			t.Fatal("normal SSH fence control", err)
		}
		if _, err := sf.f.StoreBase().Settle(ctx, ssh.ID, OutcomeNotSubmitted); err != nil {
			t.Fatal(err)
		}
		sub := sf.reserve(t, sf.issue(t))
		for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
			if err := sf.f.StoreBase().Fence(ctx, sub.ID, stage, sf.auth); err != nil {
				t.Fatal("matching sudo fence control", err)
			}
		}
	})
}

func sudoMatrixIssue(t *testing.T, sf *sudoFixture, auth PreparedAuthentication, d SudoDescriptor) SudoProfileReference {
	t.Helper()
	ctx := boundedCtx(t)
	c, err := sf.issuer.Begin(ctx, SudoValidationRequest{Account: auth.Account(), Descriptor: d,
		Actor: SudoEvidenceActor{sf.f.user, newID(), "admission matrix validation"}})
	if err != nil {
		t.Fatal("matrix challenge setup", err)
	}
	ref, err := sf.issuer.Commit(ctx, c, sf.artifact(c))
	if err != nil {
		t.Fatal("matrix receipt setup", err)
	}
	return ref
}

// @spec system-credential-protection
// @ac AC-85
func TestSudoAdmissionPublicSubstitutions(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		changes := map[string]func(*testing.T, *sudoFixture, *Request){
			"zero-profile":     func(_ *testing.T, _ *sudoFixture, r *Request) { r.Sudo.Reference = SudoProfileReference{} },
			"missing-profile":  func(_ *testing.T, _ *sudoFixture, r *Request) { r.Sudo.Reference.id = newID() },
			"foreign-store":    func(_ *testing.T, sf *sudoFixture, r *Request) { r.Sudo.Reference.store = New(sf.f.pool) },
			"format":           func(_ *testing.T, _ *sudoFixture, r *Request) { r.Sudo.Descriptor.FormatVersion = "other-format" },
			"digest":           func(_ *testing.T, _ *sudoFixture, r *Request) { r.Sudo.Descriptor.Digest[0] ^= 1 },
			"purpose":          func(_ *testing.T, _ *sudoFixture, r *Request) { r.Sudo.Descriptor.Purpose = SudoCommand },
			"kind":             func(_ *testing.T, _ *sudoFixture, r *Request) { r.Kind = KindOrdinary },
			"target":           func(_ *testing.T, _ *sudoFixture, r *Request) { r.Sudo.Descriptor.Target = "other" },
			"mode":             func(_ *testing.T, _ *sudoFixture, r *Request) { r.Sudo.Descriptor.Mode = "cached" },
			"descriptor-host":  func(_ *testing.T, _ *sudoFixture, r *Request) { r.Sudo.Descriptor.HostID = newID() },
			"descriptor-login": func(_ *testing.T, _ *sudoFixture, r *Request) { r.Sudo.Descriptor.Username = "other" },
			"other-valid-command-profile": func(t *testing.T, sf *sudoFixture, r *Request) {
				d := sf.descriptor
				d.Digest[0] ^= 1
				r.Sudo.Reference = sudoMatrixIssue(t, sf, sf.auth, d)
			},
			"other-valid-purpose-profile": func(t *testing.T, sf *sudoFixture, r *Request) {
				d := sf.descriptor
				d.Purpose = SudoCommand
				r.Sudo.Reference = sudoMatrixIssue(t, sf, sf.auth, d)
			},
			"other-valid-host-profile": func(t *testing.T, sf *sudoFixture, r *Request) {
				h := sf.f.host()
				a := accountAuth(t, sf.f, h, "ops", "other-host-fixture")
				d := sf.descriptor
				d.HostID = h
				r.Sudo.Reference = sudoMatrixIssue(t, sf, a, d)
			},
			"other-valid-root-profile": func(t *testing.T, sf *sudoFixture, r *Request) {
				a := accountAuth(t, sf.f, sf.host, "other", "other-root-fixture")
				d := sf.descriptor
				d.Username = "other"
				r.Sudo.Reference = sudoMatrixIssue(t, sf, a, d)
			},
		}
		for name, change := range changes {
			t.Run(name, func(t *testing.T) {
				sf := newSudoFixture(t)
				ref := sf.issue(t)
				r := sudoMatrixRequest(sf, ref)
				change(t, sf, &r)
				before := sudoAcceptanceSnapshot(t, sf.f)
				if sub, err := sf.f.StoreBase().Reserve(boundedCtx(t), r); !errors.Is(err, ErrSudoProfileUnavailable) || sub.ID != uuid.Nil {
					t.Fatalf("substitution admitted or wrong refusal: %v", err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
				if _, err := sf.f.StoreBase().Reserve(boundedCtx(t), sudoMatrixRequest(sf, ref)); err != nil {
					t.Fatal("unchanged-profile control", err)
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-85
func TestSudoAdmissionFreshnessAtEveryEntry(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		for _, entry := range []string{"reserve", string(FenceSudoLaunch), string(FenceSudoPrompt)} {
			for _, change := range []string{"source", "account-epoch", "policy-epoch", "host-revision", "credential-revision", "other-account"} {
				t.Run(entry+"/"+change, func(t *testing.T) {
					sf := newSudoFixture(t)
					ctx := boundedCtx(t)
					ref := sf.issue(t)
					var sub Submission
					if entry != "reserve" {
						sub = sf.reserve(t, ref)
					}
					auth := sf.auth
					want := ErrSudoProfileStale
					switch change {
					case "source":
						sf.f.StoreBase().sudoSources = nil
						want = ErrSudoEvidenceUnavailable
					case "account-epoch":
						if err := NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, ref.id, SudoEvidenceActor{sf.f.user, newID(), "matrix revocation"}); err != nil {
							t.Fatal(err)
						}
					case "policy-epoch":
						if err := connprofile.NewStore(sf.f.pool).RecordSudoMode(ctx, sf.host, connprofile.SudoPassword); err != nil {
							t.Fatal(err)
						}
					case "host-revision":
						if _, err := sf.f.pool.Exec(ctx, `UPDATE hosts SET username='changed' WHERE id=$1`, sf.host); err != nil {
							t.Fatal(err)
						}
						want = ErrAccountSnapshotChanged
					case "credential-revision":
						if _, err := sf.f.pool.Exec(ctx, `UPDATE credentials SET username='changed' WHERE id=$1`, sf.auth.Account().credential); err != nil {
							t.Fatal(err)
						}
						want = ErrAccountSnapshotChanged
					case "other-account":
						auth = accountAuth(t, sf.f, sf.host, "other", "other-account-fixture")
						want = ErrAccountSnapshotChanged
						if entry == "reserve" {
							want = ErrSudoProfileUnavailable
						}
					}
					before := sudoAcceptanceSnapshot(t, sf.f)
					var err error
					if entry == "reserve" {
						r := sudoMatrixRequest(sf, ref)
						r.Authentication = auth
						var result Submission
						result, err = sf.f.StoreBase().Reserve(ctx, r)
						if result.ID != uuid.Nil {
							t.Fatal("failed admission returned a reservation")
						}
					} else {
						err = sf.f.StoreBase().Fence(ctx, sub.ID, FenceStage(entry), auth)
					}
					if !errors.Is(err, want) {
						t.Fatalf("stale or substituted admission accepted: want %v got %v", want, err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, before)
				})
			}
		}
	})
}

// Revision, evidence and source are not caller parameters at a fence. Their
// durable associations cannot be rewritten; test the guard before each entry.
// @spec system-credential-protection
// @ac AC-85
func TestSudoAdmissionRetainedAssociations(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		for _, entry := range []string{"reserve", string(FenceSudoLaunch), string(FenceSudoPrompt)} {
			t.Run(entry, func(t *testing.T) {
				sf := newSudoFixture(t)
				ref := sf.issue(t)
				p := sudoSchemaRow(t, sf, "credprotect_sudo_profiles", "id", ref.id)
				e := sudoSchemaRow(t, sf, "credprotect_sudo_evidence", "id", p["evidence_id"])
				var sub Submission
				if entry != "reserve" {
					sub = sf.reserve(t, ref)
				}
				for _, target := range []struct {
					table, key string
					id         any
					fields     []string
				}{
					{"credprotect_sudo_profiles", "id", ref.id, []string{"revision", "evidence_id", "gate_id", "policy_id", "account_epoch", "policy_epoch", "host_revision", "exact_login", "format", "invocation_digest", "purpose", "target", "mode", "expires_at"}},
					{"credprotect_sudo_evidence", "id", p["evidence_id"], []string{"challenge_id", "source_id", "source_version", "source_manifest_digest"}},
					{"credprotect_sudo_challenges", "id", e["challenge_id"], []string{"account_snapshot", "gate_id"}},
				} {
					row := sudoSchemaRow(t, sf, target.table, target.key, target.id)
					for _, field := range target.fields {
						t.Run(target.table+"/"+field, func(t *testing.T) {
							sudoSchemaAttempt(t, sf, "retained sudo state is immutable", func(tx pgx.Tx) error {
								_, err := tx.Exec(boundedCtx(t), `UPDATE `+pgx.Identifier{target.table}.Sanitize()+` SET `+pgx.Identifier{field}.Sanitize()+`=(jsonb_populate_record(NULL::`+pgx.Identifier{target.table}.Sanitize()+`,$1)).`+pgx.Identifier{field}.Sanitize()+` WHERE id=$2`, jsonBytes(map[string]any{field: sudoSchemaChanged(row[field])}), target.id)
								return err
							})
						})
					}
				}
				if entry == "reserve" {
					sf.reserve(t, ref)
				} else if err := sf.f.StoreBase().Fence(boundedCtx(t), sub.ID, FenceStage(entry), sf.auth); err != nil {
					t.Fatal("retained association control", err)
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-85
func TestSudoAdmissionStageAndRecoveryBoundaries(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		sub := sf.reserve(t, sf.issue(t))
		for _, stage := range []FenceStage{FenceSSHPassword, FenceSSHPublicKey, FenceSSHKeyboardInteractive} {
			before := sudoAcceptanceSnapshot(t, sf.f)
			if err := sf.f.StoreBase().Fence(ctx, sub.ID, stage, sf.auth); !errors.Is(err, ErrSudoProfileUnavailable) {
				t.Fatalf("sudo reservation passed SSH fence: %v", err)
			}
			wantSudoAcceptanceSnapshot(t, sf.f, before)
		}
		for _, field := range []string{"stage", "kind"} {
			before := sudoAcceptanceSnapshot(t, sf.f)
			value := "ssh"
			if field == "kind" {
				value = string(KindOrdinary)
			}
			if _, err := sf.f.pool.Exec(ctx, `UPDATE credprotect_submissions SET `+pgx.Identifier{field}.Sanitize()+`=$1 WHERE id=$2`, value, sub.ID); err == nil {
				t.Fatal("stage or kind rewrite allowed")
			}
			wantSudoAcceptanceSnapshot(t, sf.f, before)
		}
		if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeNotSubmitted); err != nil {
			t.Fatal(err)
		}
		retained := sudoMislabeledBoundSubmission(t, sf, SudoProfileReference{sf.f.StoreBase(), subProfileID(t, sf, sub.ID)})
		sf.f.clock.Advance(2 * time.Minute)
		if _, err := sf.f.StoreBase().ReleaseIfUntransmittable(ctx, retained.ID); err != nil {
			t.Fatal("proof must survive admission refusal", err)
		}
		if _, err := sf.f.StoreBase().Settle(ctx, retained.ID, OutcomeNotSubmitted); err != nil {
			t.Fatal("settlement must survive admission refusal", err)
		}
	})
}

func subProfileID(t *testing.T, sf *sudoFixture, id uuid.UUID) uuid.UUID {
	t.Helper()
	var profile uuid.UUID
	if err := sf.f.pool.QueryRow(boundedCtx(t), `SELECT profile_id FROM credprotect_sudo_submission_bindings WHERE submission_id=$1`, id).Scan(&profile); err != nil {
		t.Fatal(err)
	}
	return profile
}

// @spec system-credential-protection
// @ac AC-85
func TestSudoAdmissionFamilyRevisionBinding(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		first := sf.begin(t)
		ref1, err := sf.issuer.Commit(ctx, first, sf.artifact(first))
		if err != nil {
			t.Fatal(err)
		}
		second, err := sf.issuer.Begin(ctx, SudoValidationRequest{Account: sf.auth.Account(), Descriptor: sf.descriptor, Actor: SudoEvidenceActor{sf.f.user, newID(), "next retained revision"}, FamilyID: first.context.FamilyID})
		if err != nil {
			t.Fatal(err)
		}
		ref2, err := sf.issuer.Commit(ctx, second, sf.artifact(second))
		if err != nil {
			t.Fatal(err)
		}
		for index, ref := range []SudoProfileReference{ref1, ref2} {
			sub := sf.reserve(t, ref)
			var revision int64
			var profile, evidence, challenge, root uuid.UUID
			if err := sf.f.pool.QueryRow(ctx, `SELECT b.revision,b.profile_id,b.evidence_id,e.challenge_id,g.root_id FROM credprotect_sudo_submission_bindings b JOIN credprotect_sudo_evidence e ON e.id=b.evidence_id JOIN credprotect_sudo_account_gates g ON g.id=b.gate_id WHERE b.submission_id=$1`, sub.ID).Scan(&revision, &profile, &evidence, &challenge, &root); err != nil {
				t.Fatal(err)
			}
			wantChallenge := first.id
			if index == 1 {
				wantChallenge = second.id
			}
			if revision != int64(index+1) || profile != ref.id || challenge != wantChallenge || root == uuid.Nil || evidence == uuid.Nil {
				t.Fatal("reservation lost exact family revision/evidence/challenge/root binding")
			}
			binding := sudoSchemaRow(t, sf, "credprotect_sudo_submission_bindings", "submission_id", sub.ID)
			for _, field := range []string{"profile_id", "revision", "evidence_id", "gate_id", "policy_id", "account_epoch", "policy_epoch", "host_revision", "exact_login", "format", "invocation_digest", "purpose", "target", "mode", "expires_at"} {
				t.Run(fmt.Sprintf("revision-%d/%s", revision, field), func(t *testing.T) {
					sudoSchemaAttempt(t, sf, "retained sudo state is immutable", func(tx pgx.Tx) error {
						_, err := tx.Exec(ctx, `UPDATE credprotect_sudo_submission_bindings SET `+pgx.Identifier{field}.Sanitize()+`=(jsonb_populate_record(NULL::credprotect_sudo_submission_bindings,$1)).`+pgx.Identifier{field}.Sanitize()+` WHERE submission_id=$2`, jsonBytes(map[string]any{field: sudoSchemaChanged(binding[field])}), sub.ID)
						return err
					})
				})
			}
			before := sudoAcceptanceSnapshot(t, sf.f)
			for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
				if err := sf.f.StoreBase().Fence(ctx, sub.ID, stage, sf.auth); err != nil {
					t.Fatal("matching revision fence control", err)
				}
			}
			after := sudoAcceptanceSnapshot(t, sf.f)
			for _, table := range sudoSchemaTables {
				if before[table] != after[table] {
					t.Fatalf("fence rewrote retained association %s", table)
				}
			}
			if _, err := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeNotSubmitted); err != nil {
				t.Fatal(err)
			}
		}
	})
}

// Rebuild only the sudo migration around a real bound SSH row in this test's
// owned database. This creates a pre-0075 sudo row without disabling guards.
// It is a legacy admission fixture, not cumulative migration evidence.
// @spec system-credential-protection
// @ac AC-85
func TestSudoAdmissionLegacyRelabelRefusal(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		ssh := boundReserve(t, sf.f, sf.auth, KindVerification)
		row := sudoSchemaRow(t, sf, "credprotect_submissions", "id", ssh.ID)
		if _, err := sf.f.StoreBase().Settle(ctx, ssh.ID, OutcomeNotSubmitted); err != nil {
			t.Fatal(err)
		}
		source, err := os.ReadFile("../db/migrations/0075_sudo_profiles.sql")
		if err != nil {
			t.Fatal(err)
		}
		up, down, ok := strings.Cut(string(source), "-- +goose Down")
		if !ok {
			t.Fatal("missing rollback fixture")
		}
		id := newID()
		tx, err := sf.f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		restoreMutation := fixtureEmptyMutationMigration(t, ctx, tx)
		if _, err := tx.Exec(ctx, down); err != nil {
			t.Fatal("legacy fixture rollback", err)
		}
		sudoSchemaSetupInsert(t, tx, "credprotect_submissions", sudoSchemaClone(t, row, map[string]any{"id": id, "stage": "sudo"}))
		if _, err := tx.Exec(ctx, up); err != nil {
			t.Fatal("legacy fixture upgrade", err)
		}
		restoreMutation()
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		for _, stage := range []FenceStage{FenceSSHPassword, FenceSSHPublicKey, FenceSSHKeyboardInteractive, FenceSudoLaunch, FenceSudoPrompt} {
			t.Run(string(stage), func(t *testing.T) {
				before := sudoAcceptanceSnapshot(t, sf.f)
				if err := sf.f.StoreBase().Fence(ctx, id, stage, sf.auth); !errors.Is(err, ErrSudoProfileUnavailable) {
					t.Fatalf("legacy sudo passed relabeled fence: %v", err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
			})
		}
		for _, field := range []string{"stage", "kind"} {
			before := sudoAcceptanceSnapshot(t, sf.f)
			value := "ssh"
			if field == "kind" {
				value = string(KindOrdinary)
			}
			if _, err := sf.f.pool.Exec(ctx, `UPDATE credprotect_submissions SET `+pgx.Identifier{field}.Sanitize()+`=$1 WHERE id=$2`, value, id); err == nil {
				t.Fatal("legacy stage or kind rewrite allowed")
			}
			wantSudoAcceptanceSnapshot(t, sf.f, before)
		}
		sf.f.clock.Advance(2 * time.Minute)
		if _, err := sf.f.StoreBase().ReleaseIfUntransmittable(ctx, id); err != nil {
			t.Fatal("legacy proof refused", err)
		}
		if _, err := sf.f.StoreBase().Settle(ctx, id, OutcomeNotSubmitted); err != nil {
			t.Fatal("legacy settlement refused", err)
		}
	})
}
