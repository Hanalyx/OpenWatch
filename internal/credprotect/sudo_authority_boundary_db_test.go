//go:build openwatch_adapter_fixture

package credprotect

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/google/uuid"
)

func sudoBoundaryRequest(sf *sudoFixture) SudoValidationRequest {
	return SudoValidationRequest{Account: sf.auth.Account(), Descriptor: sf.descriptor,
		Actor: SudoEvidenceActor{sf.f.user, newID(), "issuer boundary validation"}}
}

// @spec system-credential-protection
// @ac AC-83
func TestSudoAuthoritySourceSelection(t *testing.T) {
	t.Run("system-credential-protection/AC-83", func(t *testing.T) {
		sf := newSudoFixture(t)
		if len(productionSudoSources) != 0 {
			t.Fatal("production source registry is enabled")
		}
		before := sudoAcceptanceSnapshot(t, sf.f)
		for _, label := range [][2]string{{"", ""}, {"unknown", "1"}, {"fixture", "1"}, {"fixture", "2"}, {"disabled", "1"}} {
			if source, err := OpenSudoEvidenceSource(label[0], label[1]); !errors.Is(err, ErrSudoEvidenceUnavailable) || source.source != nil {
				t.Fatalf("caller source label granted authority: %v", err)
			}
		}
		original := sf.f.StoreBase().sudoSources
		for name, change := range map[string]func(*sudoSource){
			"id": func(s *sudoSource) { s.id = "" }, "version": func(s *sudoSource) { s.version = "" },
			"manifest": func(s *sudoSource) { s.manifest = [32]byte{} }, "disabled": func(s *sudoSource) { s.verify = nil },
			"duration": func(s *sudoSource) { s.duration = 0 }, "lifetime": func(s *sudoSource) { s.lifetime = 0 }, "proof-limit": func(s *sudoSource) { s.proofLimit = 0 },
		} {
			t.Run(name, func(t *testing.T) {
				source := *sf.issuer.source
				change(&source)
				sf.f.StoreBase().sudoSources = map[string]*sudoSource{sudoSourceKey(source.id, source.version): &source}
				defer func() { sf.f.StoreBase().sudoSources = original }()
				if issuer, err := NewSudoEvidenceIssuer(sf.f.StoreBase(), SudoEvidenceSource{&source}); !errors.Is(err, ErrSudoEvidenceUnavailable) || issuer != nil {
					t.Fatalf("disabled source granted issuer: %v", err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
			})
		}
		source := *sf.issuer.source
		for _, input := range []struct {
			store  *Store
			source SudoEvidenceSource
		}{
			{nil, SudoEvidenceSource{sf.issuer.source}}, {sf.f.StoreBase(), SudoEvidenceSource{}},
			{New(sf.f.pool), SudoEvidenceSource{sf.issuer.source}}, {sf.f.StoreBase(), SudoEvidenceSource{&source}},
		} {
			if issuer, err := NewSudoEvidenceIssuer(input.store, input.source); !errors.Is(err, ErrSudoEvidenceUnavailable) || issuer != nil {
				t.Fatalf("foreign source granted issuer: %v", err)
			}
		}
		wantSudoAcceptanceSnapshot(t, sf.f, before)
		if issuer, err := NewSudoEvidenceIssuer(sf.f.StoreBase(), SudoEvidenceSource{sf.issuer.source}); err != nil || issuer == nil {
			t.Fatal("registered fixture control", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-83
func TestSudoAuthorityIssuerAndChallengeHandles(t *testing.T) {
	t.Run("system-credential-protection/AC-83", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := boundedCtx(t)
		c := sf.begin(t)
		before := sudoAcceptanceSnapshot(t, sf.f)
		copiedSource := *sf.issuer.source
		for name, issuer := range map[string]*SudoEvidenceIssuer{
			"nil": nil, "zero": {}, "foreign-store": {store: New(sf.f.pool), source: sf.issuer.source},
			"forged-source": {store: sf.f.StoreBase(), source: &copiedSource},
		} {
			t.Run(name, func(t *testing.T) {
				if got, err := issuer.Begin(ctx, sudoBoundaryRequest(sf)); !errors.Is(err, ErrSudoEvidenceUnavailable) || !reflect.DeepEqual(got, SudoValidationChallenge{}) {
					t.Fatalf("untrusted issuer began challenge: %v", err)
				}
				if got, err := issuer.Commit(ctx, c, sf.artifact(c)); !errors.Is(err, ErrSudoEvidenceUnavailable) || got != (SudoProfileReference{}) {
					t.Fatalf("untrusted issuer committed evidence: %v", err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
			})
		}
		other, err := NewSudoEvidenceIssuer(sf.f.StoreBase(), SudoEvidenceSource{sf.issuer.source})
		if err != nil {
			t.Fatal(err)
		}
		for name, challenge := range map[string]SudoValidationChallenge{
			"zero": {}, "id-without-issuer": {id: c.id, context: c.context}, "foreign-issuer": {issuer: other, id: c.id, context: c.context, account: c.account},
			"unretained": {issuer: sf.issuer, id: newID(), context: c.context, account: c.account},
			"changed-retained-context": func() SudoValidationChallenge {
				forged := c
				forged.context.Actor.ActionID = newID()
				return forged
			}(),
		} {
			t.Run(name, func(t *testing.T) {
				if got, err := sf.issuer.Commit(ctx, challenge, sf.artifact(challenge)); err == nil || got != (SudoProfileReference{}) {
					t.Fatalf("untrusted challenge committed evidence: %v", err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
			})
		}
		public, err := sf.issuer.Context(c)
		if err != nil {
			t.Fatal(err)
		}
		public.Actor.ActionID = newID()
		public.Descriptor.Digest[0] ^= 1
		var receipt struct{ Receipt sudoReceipt }
		if err := json.Unmarshal(sf.artifact(c), &receipt); err != nil {
			t.Fatal(err)
		}
		receipt.Receipt.Context = public
		if got, err := sf.issuer.Commit(ctx, c, signedFixtureReceipt(receipt.Receipt)); !errors.Is(err, ErrSudoEvidenceInvalid) || got != (SudoProfileReference{}) {
			t.Fatalf("copied public claims issued evidence: %v", err)
		}
		wantSudoAcceptanceSnapshot(t, sf.f, before)
		unchanged, err := sf.issuer.Context(c)
		if err != nil || !reflect.DeepEqual(unchanged, c.context) {
			t.Fatal("public context edited sealed challenge", err)
		}
		if ref, err := sf.issuer.Commit(ctx, c, sf.artifact(c)); err != nil || ref.id == uuid.Nil {
			t.Fatal("sealed challenge control", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-83
func TestSudoAuthorityBeginRollback(t *testing.T) {
	t.Run("system-credential-protection/AC-83", func(t *testing.T) {
		for name, change := range map[string]func(*SudoValidationRequest){
			"actor": func(r *SudoValidationRequest) { r.Actor.ID = uuid.Nil }, "action": func(r *SudoValidationRequest) { r.Actor.ActionID = uuid.Nil },
			"basis": func(r *SudoValidationRequest) { r.Actor.Basis = " " }, "descriptor": func(r *SudoValidationRequest) { r.Descriptor.Digest = [32]byte{} },
			"account": func(r *SudoValidationRequest) { r.Account = AccountSnapshot{} }, "missing-family": func(r *SudoValidationRequest) { r.FamilyID = newID() },
		} {
			t.Run(name, func(t *testing.T) {
				sf := newSudoFixture(t)
				r := sudoBoundaryRequest(sf)
				change(&r)
				before := sudoAcceptanceSnapshot(t, sf.f)
				if c, err := sf.issuer.Begin(boundedCtx(t), r); err == nil || !reflect.DeepEqual(c, SudoValidationChallenge{}) {
					t.Fatalf("invalid Begin produced challenge: %v", err)
				}
				wantSudoAcceptanceSnapshot(t, sf.f, before)
				if c, err := sf.issuer.Begin(boundedCtx(t), sudoBoundaryRequest(sf)); err != nil || c.id == uuid.Nil {
					t.Fatal("valid Begin control", err)
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-83
func TestSudoAuthoritySourceFreeAdministrator(t *testing.T) {
	t.Run("system-credential-protection/AC-83", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		ctx := boundedCtx(t)
		production := New(sf.f.pool, WithClock(sf.f.clock))
		sf.f.StoreBase().sudoSources = nil
		before := sudoAcceptanceSnapshot(t, sf.f)
		actor := SudoEvidenceActor{sf.f.user, newID(), "source-free administrative revocation"}
		admin := NewSudoProfileAdministrator(production)
		if err := admin.Revoke(ctx, ref.id, actor); err != nil {
			t.Fatal("source-free revocation refused", err)
		}
		after := sudoAcceptanceSnapshot(t, sf.f)
		for table, hash := range before {
			if table != "credprotect_sudo_account_gates" && table != "credprotect_sudo_revocations" && after[table] != hash {
				t.Errorf("source-free admin changed %s", table)
			}
		}
		_, epoch := sudoIsolationEpoch(t, sf, ref)
		if epoch != 2 || sudoCount(t, sf.f, "credprotect_sudo_revocations") != 1 {
			t.Fatal("source-free revocation missing restrictive event")
		}
		if err := admin.Revoke(ctx, ref.id, actor); err != nil {
			t.Fatal(err)
		}
		wantSudoAcceptanceSnapshot(t, sf.f, after)
		if issuer, err := NewSudoEvidenceIssuer(production, SudoEvidenceSource{sf.issuer.source}); !errors.Is(err, ErrSudoEvidenceUnavailable) || issuer != nil {
			t.Fatalf("source-free administrator granted issuance: %v", err)
		}
		wantSudoAcceptanceSnapshot(t, sf.f, after)
	})
}
