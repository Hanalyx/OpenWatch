//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/connprofile"
)

// @spec system-credential-protection
// @ac AC-84
func TestSudoChallengeNeverRebases(t *testing.T) {
	t.Run("system-credential-protection/AC-84", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := context.Background()
		initial := sf.issue(t)
		policy := sf.begin(t)
		if err := connprofile.NewStore(sf.f.pool).RecordSudoMode(ctx, sf.host, connprofile.SudoPassword); err != nil {
			t.Fatal(err)
		}
		if _, err := sf.issuer.Commit(ctx, policy, sf.artifact(policy)); !errors.Is(err, ErrSudoProfileStale) {
			t.Fatal("receipt rebased onto policy epoch", err)
		}
		account := sf.begin(t)
		if err := NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, initial.id, SudoEvidenceActor{sf.f.user, newID(), "during validation"}); err != nil {
			t.Fatal(err)
		}
		if _, err := sf.issuer.Commit(ctx, account, sf.artifact(account)); !errors.Is(err, ErrSudoProfileStale) {
			t.Fatal("receipt rebased onto account epoch", err)
		}
		edited := sf.begin(t)
		if _, err := sf.f.pool.Exec(ctx, `UPDATE credentials SET username='changed' WHERE id=$1`, sf.auth.Account().credential); err != nil {
			t.Fatal(err)
		}
		if _, err := sf.issuer.Commit(ctx, edited, sf.artifact(edited)); !errors.Is(err, ErrAccountSnapshotChanged) {
			t.Fatal("receipt rebased onto edited authentication", err)
		}
		if sudoCount(t, sf.f, "credprotect_sudo_evidence") != 1 {
			t.Fatal("stale challenges left partial evidence")
		}
	})
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoFamilyPredecessorChain(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := context.Background()
		first := sf.begin(t)
		ref, err := sf.issuer.Commit(ctx, first, sf.artifact(first))
		if err != nil {
			t.Fatal(err)
		}
		request := func() SudoValidationRequest {
			return SudoValidationRequest{Account: sf.auth.Account(), Descriptor: sf.descriptor, Actor: SudoEvidenceActor{sf.f.user, newID(), "same profile family"}, FamilyID: first.context.FamilyID}
		}
		left, err := sf.issuer.Begin(ctx, request())
		if err != nil {
			t.Fatal(err)
		}
		right, err := sf.issuer.Begin(ctx, request())
		if err != nil {
			t.Fatal(err)
		}
		if left.context.PriorProfileID != ref.id || right.context.PriorProfileID != ref.id {
			t.Fatal("predecessor capture lost")
		}
		next, err := sf.issuer.Commit(ctx, left, sf.artifact(left))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := sf.issuer.Commit(ctx, right, sf.artifact(right)); err == nil {
			t.Fatal("family branched")
		}
		var revision int64
		if err := sf.f.pool.QueryRow(ctx, `SELECT revision FROM credprotect_sudo_profiles WHERE id=$1`, next.id).Scan(&revision); err != nil || revision != 2 {
			t.Fatal("family revision skipped", err)
		}
		if sudoCount(t, sf.f, "credprotect_sudo_evidence") != 2 || sudoCount(t, sf.f, "credprotect_sudo_profiles") != 2 {
			t.Fatal("losing successor left partial evidence")
		}
	})
}
