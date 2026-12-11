//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-96
func TestSudoClosedBoundaryVerifierCalls(t *testing.T) {
	t.Run("system-credential-protection/AC-96", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		var calls atomic.Int32
		verify := sf.issuer.source.verify
		sf.issuer.source.verify = func(ctx context.Context, raw []byte, c SudoValidationContext) (sudoReceipt, error) {
			calls.Add(1)
			return verify(ctx, raw, c)
		}
		c := sf.begin(t)
		if calls.Load() != 0 {
			t.Fatal("Begin invoked verifier")
		}
		ref, err := sf.issuer.Commit(ctx, c, sf.artifact(c))
		if err != nil {
			t.Fatal(err)
		}
		if calls.Load() != 1 {
			t.Fatal("Commit did not authenticate exactly one raw artifact")
		}
		sf.f.clock.Advance(2 * time.Minute)
		if got, err := sf.f.StoreBase().ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor); err != nil || got != ref {
			t.Fatal("stored evidence lookup control", err)
		}
		sub := sf.reserve(t, ref)
		for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
			if err := sf.f.StoreBase().Fence(ctx, sub.ID, stage, sf.auth); err != nil {
				t.Fatal("stored fence control", err)
			}
		}
		if calls.Load() != 1 {
			t.Fatal("admission performed fresh validation at lookup")
		}
		for _, view := range []string{"production", "withdrawn"} {
			t.Run(view, func(t *testing.T) {
				store := sf.f.StoreBase()
				if view == "production" {
					store = New(sf.f.pool, WithClock(sf.f.clock))
				} else {
					store.sudoSources = nil
				}
				before := sudoAcceptanceSnapshot(t, sf.f)
				if got, err := store.ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor); !errors.Is(err, ErrSudoEvidenceUnavailable) || got != (SudoProfileReference{}) {
					t.Fatalf("closed source resolved persisted fixture: %v", err)
				}
				// Rebind the private candidate to this Store to reach source validation,
				// rather than merely exercising the foreign-Store capability guard.
				r := sudoMatrixRequest(sf, SudoProfileReference{store, ref.id})
				if got, err := store.Reserve(ctx, r); !errors.Is(err, ErrSudoEvidenceUnavailable) || got.ID != uuid.Nil {
					t.Fatalf("closed source reserved persisted fixture: %v", err)
				}
				for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
					if err := store.Fence(ctx, sub.ID, stage, sf.auth); !errors.Is(err, ErrSudoEvidenceUnavailable) {
						t.Fatalf("closed source passed persisted fixture fence: %v", err)
					}
				}
				if calls.Load() != 1 {
					t.Fatal("closed-source refusal invoked verifier")
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-96
func TestSudoClosedBoundaryOpaqueJSON(t *testing.T) {
	t.Run("system-credential-protection/AC-96", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		c := sf.begin(t)
		public, err := sf.issuer.Context(c)
		if err != nil {
			t.Fatal(err)
		}
		wire := jsonBytes(map[string]any{"context": public, "id": c.id, "source": "fixture", "version": "1", "proof_limit": 99999, "duration": 99999, "lifetime": 99999, "InvokingUser": true, "PasswordTries": 1})
		before := sudoAcceptanceSnapshot(t, sf.f)
		t.Run("issuer", func(t *testing.T) {
			issuer := *sf.issuer
			if err := json.Unmarshal(wire, &issuer); !errors.Is(err, ErrInvalid) || issuer.store != nil || issuer.source != nil {
				t.Fatal("JSON retained or forged issuer authority", err)
			}
			if got, err := issuer.Begin(ctx, sudoBoundaryRequest(sf)); !errors.Is(err, ErrSudoEvidenceUnavailable) || !reflect.DeepEqual(got, SudoValidationChallenge{}) {
				t.Fatalf("decoded issuer began validation: %v", err)
			}
		})
		t.Run("source", func(t *testing.T) {
			source := SudoEvidenceSource{sf.issuer.source}
			if err := json.Unmarshal(wire, &source); !errors.Is(err, ErrInvalid) || source.source != nil {
				t.Fatal("JSON retained or forged source authority", err)
			}
			if issuer, err := NewSudoEvidenceIssuer(sf.f.StoreBase(), source); !errors.Is(err, ErrSudoEvidenceUnavailable) || issuer != nil {
				t.Fatalf("decoded source granted issuer: %v", err)
			}
		})
		t.Run("challenge", func(t *testing.T) {
			challenge := c
			if err := json.Unmarshal(wire, &challenge); !errors.Is(err, ErrInvalid) || !reflect.DeepEqual(challenge, SudoValidationChallenge{}) {
				t.Fatal("JSON retained or forged challenge", err)
			}
			if got, err := sf.issuer.Commit(ctx, challenge, sf.artifact(c)); !errors.Is(err, ErrSudoEvidenceInvalid) || got != (SudoProfileReference{}) {
				t.Fatalf("decoded challenge issued evidence: %v", err)
			}
		})
		t.Run("reference", func(t *testing.T) {
			ref := SudoProfileReference{sf.f.StoreBase(), newID()}
			if err := json.Unmarshal(wire, &ref); !errors.Is(err, ErrInvalid) || ref != (SudoProfileReference{}) {
				t.Fatal("JSON retained or forged profile reference", err)
			}
		})
		t.Run("administrator", func(t *testing.T) {
			admin := *NewSudoProfileAdministrator(sf.f.StoreBase())
			if err := json.Unmarshal(wire, &admin); !errors.Is(err, ErrInvalid) || admin.store != nil {
				t.Fatal("JSON retained or forged administrator", err)
			}
			if err := admin.Revoke(ctx, newID(), SudoEvidenceActor{sf.f.user, newID(), "decoded admin"}); !errors.Is(err, ErrInvalid) {
				t.Fatal("decoded admin retained authority", err)
			}
		})
		if ref, err := sf.issuer.Commit(ctx, c, wire); !errors.Is(err, ErrSudoEvidenceInvalid) || ref != (SudoProfileReference{}) {
			t.Fatalf("legacy public claims issued evidence: %v", err)
		}
		wantSudoAcceptanceSnapshot(t, sf.f, before)
		if _, err := sf.issuer.Commit(ctx, c, sf.artifact(c)); err != nil {
			t.Fatal("unchanged sealed authority control", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-96
func TestSudoClosedBoundaryHintsAndCaps(t *testing.T) {
	t.Run("system-credential-protection/AC-96", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		// Persist real legacy hint fields and arbitrary caller cap labels. Neither
		// is a registration interface for the trusted verifier or its fixed caps.
		hints := jsonBytes(map[string]any{"source": "fixture", "version": "1", "proof_limit": 99999, "duration": 99999, "lifetime": 99999})
		if err := connprofile.NewStore(sf.f.pool).RecordSudoMode(ctx, sf.host, connprofile.SudoPassword); err != nil {
			t.Fatal(err)
		}
		if _, err := sf.f.pool.Exec(ctx, `UPDATE hosts SET tags=ARRAY[$2]::text[] WHERE id=$1`, sf.host, string(hints)); err != nil {
			t.Fatal(err)
		}
		production := New(sf.f.pool, WithClock(sf.f.clock))
		before := sudoAcceptanceSnapshot(t, sf.f)
		if source, err := OpenSudoEvidenceSource("fixture", "1"); !errors.Is(err, ErrSudoEvidenceUnavailable) || source.source != nil {
			t.Fatalf("database hints registered production source: %v", err)
		}
		if ref, err := production.ResolveSudoProfile(ctx, sf.auth.Account(), sf.descriptor); !errors.Is(err, ErrSudoProfileUnavailable) || ref != (SudoProfileReference{}) {
			t.Fatalf("legacy hint became production evidence: %v", err)
		}
		wantSudoAcceptanceSnapshot(t, sf.f, before)
		source := sf.issuer.source
		c := sf.begin(t)
		if c.context.NotAfter.Sub(c.context.StartedAt) != time.Minute || source.duration != time.Minute || source.lifetime != time.Hour || source.proofLimit != 4096 {
			t.Fatal("database hints changed fixed source caps")
		}
		before = sudoAcceptanceSnapshot(t, sf.f)
		for _, capName := range []string{"proof-limit", "lifetime", "issuance-duration"} {
			t.Run(capName, func(t *testing.T) {
				r := sudoBoundaryReceipt(t, sf, c)
				switch capName {
				case "proof-limit":
					r.Proof = make([]byte, 4097)
				case "lifetime":
					r.ExpiresAt = r.ExpiresAt.Add(time.Microsecond)
				case "issuance-duration":
					r.Context.NotAfter = r.Context.NotAfter.Add(time.Hour)
				}
				var envelope map[string]json.RawMessage
				if err := json.Unmarshal(signedFixtureReceipt(r), &envelope); err != nil {
					t.Fatal(err)
				}
				envelope["SourceCaps"] = json.RawMessage(hints)
				if ref, err := sf.issuer.Commit(ctx, c, jsonBytes(envelope)); !errors.Is(err, ErrSudoEvidenceInvalid) || ref != (SudoProfileReference{}) {
					t.Fatalf("caller labels expanded trusted source caps: %v", err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
			})
		}
		valid := sudoBoundaryReceipt(t, sf, c)
		valid.Proof = make([]byte, 4096)
		if ref, err := sf.issuer.Commit(ctx, c, signedFixtureReceipt(valid)); err != nil || ref.id == uuid.Nil {
			t.Fatal("exact fixed-cap control refused", err)
		}
		if source.proofLimit != 4096 || source.lifetime != time.Hour || source.duration != time.Minute || len(productionSudoSources) != 0 {
			t.Fatal("caller or database input mutated trusted registration")
		}
	})
}
