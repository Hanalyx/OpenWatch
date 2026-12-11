//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-106
func TestLifecycleSweepHiddenOwner(t *testing.T) {
	t.Run("system-credential-protection/AC-106", func(t *testing.T) {
		for _, mode := range []string{"1", "2"} {
			t.Run("hidepid="+mode, func(t *testing.T) {
				f := newFixture(t)
				k := startVisibilityKernel(t, mode)
				registered := f.registeredProcess(k.owner)
				store := fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(k)), f)
				req := f.req(f.cred("hidden-swept-owner"), f.host(), pw(1), KindVerification)
				req.Owner = registered
				sub, err := store.Reserve(context.Background(), req)
				if err != nil {
					t.Fatal(err)
				}
				if err := store.Fence(context.Background(), sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
					t.Fatal(err)
				}
				f.clock.Advance(6 * time.Minute)
				k.hide(t, mode)
				progress, err := store.SweepBatch(context.Background(), uuid.Nil)
				if err != nil || progress.Expired != 1 || progress.Released != 0 || !f.slotHeld(sub.ID) {
					t.Fatalf("hidden owner released: %+v %v", progress, err)
				}
				before := f.releaseSnapshot()
				if _, err := store.SweepBatch(context.Background(), uuid.Nil); err != nil {
					t.Fatal(err)
				}
				f.wantReleaseSnapshot(before)
				k.action(t, "kill")
				progress, err = store.SweepBatch(context.Background(), uuid.Nil)
				if err != nil || progress.Released != 1 {
					t.Fatalf("terminated hidden owner not recovered: %+v %v", progress, err)
				}
				f.wantTerminationProof(sub.ID, registered)
			})
		}
	})
}
