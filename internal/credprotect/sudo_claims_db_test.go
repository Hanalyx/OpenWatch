//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func signedFixtureReceipt(r sudoReceipt) []byte {
	m := hmac.New(sha256.New, []byte("isolated-fixture-authenticator"))
	_, _ = m.Write(jsonBytes(r))
	return jsonBytes(struct {
		Receipt sudoReceipt
		MAC     []byte
	}{r, m.Sum(nil)})
}

// @spec system-credential-protection
// @ac AC-84
func TestSudoAuthenticatedClaimSubstitutions(t *testing.T) {
	t.Run("system-credential-protection/AC-84", func(t *testing.T) {
		sf := newSudoFixture(t)
		c := sf.begin(t)
		var envelope struct {
			Receipt sudoReceipt
			MAC     []byte
		}
		if err := json.Unmarshal(sf.artifact(c), &envelope); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name  string
			alter func(*sudoReceipt)
		}{
			{"challenge", func(r *sudoReceipt) { r.Context.ChallengeID = newID() }}, {"source", func(r *sudoReceipt) { r.Context.SourceID = "other" }}, {"source-version", func(r *sudoReceipt) { r.Context.SourceVersion = "2" }}, {"manifest", func(r *sudoReceipt) { r.Context.SourceManifestDigest[0] ^= 1 }},
			{"account", func(r *sudoReceipt) { r.Context.ExactLogin = "other" }}, {"host", func(r *sudoReceipt) { r.Context.HostID = newID() }}, {"revision", func(r *sudoReceipt) { r.Context.HostRevision++ }}, {"digest", func(r *sudoReceipt) { r.Context.Descriptor.Digest[0] ^= 1 }},
			{"purpose", func(r *sudoReceipt) { r.Context.Descriptor.Purpose = SudoCommand }}, {"epoch", func(r *sudoReceipt) { r.Context.PolicyEpoch++ }}, {"account-epoch", func(r *sudoReceipt) { r.Context.AccountEpoch++ }}, {"actor", func(r *sudoReceipt) { r.Context.Actor.ID = newID() }},
			{"proof", func(r *sudoReceipt) { r.Proof = nil }}, {"proof-limit", func(r *sudoReceipt) { r.Proof = make([]byte, 4097) }}, {"coverage", func(r *sudoReceipt) { r.Coverage = "" }}, {"invoking-user", func(r *sudoReceipt) { r.InvokingUser = false }}, {"tries", func(r *sudoReceipt) { r.PasswordTries = 2 }}, {"PAM", func(r *sudoReceipt) { r.MaxPAMFailures = 2 }},
			{"future", func(r *sudoReceipt) { r.ValidatedAt = r.ValidatedAt.Add(time.Second) }}, {"early", func(r *sudoReceipt) { r.ValidatedAt = r.ValidatedAt.Add(-time.Microsecond) }}, {"expired", func(r *sudoReceipt) { r.ExpiresAt = r.ValidatedAt }}, {"lifetime", func(r *sudoReceipt) { r.ExpiresAt = r.ExpiresAt.Add(time.Hour) }}, {"precision", func(r *sudoReceipt) { r.ExpiresAt = r.ExpiresAt.Add(time.Nanosecond) }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				r := envelope.Receipt
				tc.alter(&r)
				if _, err := sf.issuer.Commit(context.Background(), c, signedFixtureReceipt(r)); !errors.Is(err, ErrSudoEvidenceInvalid) {
					t.Fatalf("authenticated wrong claim accepted: %s %v", tc.name, err)
				}
			})
		}
		ref, err := sf.issuer.Commit(context.Background(), c, sf.artifact(c))
		if err != nil {
			t.Fatal(err)
		}
		altered := envelope.Receipt
		altered.Proof = []byte("different authenticated artifact")
		if _, err = sf.issuer.Commit(context.Background(), c, signedFixtureReceipt(altered)); !errors.Is(err, ErrSudoEvidenceConflict) {
			t.Fatal("changed duplicate artifact accepted", err)
		}
		if ref.store != sf.f.StoreBase() || sudoCount(t, sf.f, "credprotect_sudo_evidence") != 1 {
			t.Fatal("claims left partial evidence")
		}
	})
}

// @spec system-credential-protection
// @ac AC-91
func TestSudoAdministratorIdempotence(t *testing.T) {
	t.Run("system-credential-protection/AC-91", func(t *testing.T) {
		sf := newSudoFixture(t)
		ref := sf.issue(t)
		actor := SudoEvidenceActor{sf.f.user, newID(), "same restrictive action"}
		admin := NewSudoProfileAdministrator(sf.f.StoreBase())
		ctx := context.Background()
		for n := 0; n < 3; n++ {
			if err := admin.Revoke(ctx, ref.id, actor); err != nil {
				t.Fatal(err)
			}
		}
		actor.Basis = "changed"
		if err := admin.Revoke(ctx, ref.id, actor); !errors.Is(err, ErrSudoEvidenceConflict) {
			t.Fatal("action rebased", err)
		}
		if sudoCount(t, sf.f, "credprotect_sudo_revocations") != 1 {
			t.Fatal("duplicate administrator action advanced twice")
		}
		if _, err := sf.f.StoreBase().Reserve(ctx, Request{Authentication: sf.auth, Kind: KindVerification, Stage: "sudo", Owner: owner, TTL: time.Minute, Sudo: &SudoAdmission{ref, sf.descriptor}}); !errors.Is(err, ErrSudoProfileStale) {
			t.Fatal("revoked reference admitted", err)
		}
	})
}
