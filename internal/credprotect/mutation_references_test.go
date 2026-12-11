//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
)

// @spec system-credential-protection
// @ac AC-115
func TestMutationRetainedReferences(t *testing.T) {
	t.Run("system-credential-protection/AC-115", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		h, c := f.host(), f.localCred("original")
		sub := f.reserve(c, h, pw(91), KindVerification)
		origin, e := f.store.CaptureObservation(ctx, ObservationSelection{HostID: h, CredentialID: c, Consumer: ObservationKensaApply})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.pool.Exec(ctx, "UPDATE credentials SET username='edited' WHERE id=$1", c); e != nil {
			t.Fatal(e)
		}
		tx, e := f.pool.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		refs := []MutationReference{{Ordinal: 0, SubmissionID: sub.ID}}
		if e = f.store.LockMutationReferencesWith(ctx, tx, origin, refs); e != nil {
			t.Fatal("historical link rejected after account edit", e)
		}
		other := f.host()
		foreign, e := f.store.CaptureObservation(ctx, ObservationSelection{HostID: other, CredentialID: c, Consumer: ObservationKensaApply})
		if e != nil {
			t.Fatal(e)
		}
		if e = f.store.LockMutationReferencesWith(ctx, tx, foreign, refs); e == nil {
			t.Fatal("submission redirected to foreign host")
		}
	})
}
