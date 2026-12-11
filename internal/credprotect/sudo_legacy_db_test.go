//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-85
func TestSudoLegacyAdmissionRefuses(t *testing.T) {
	t.Run("system-credential-protection/AC-85", func(t *testing.T) {
		f, _, p := accountFixture(t)
		_, err := f.StoreBase().Reserve(context.Background(), Request{Authentication: p, Kind: KindVerification, Stage: "sudo", Owner: owner, TTL: time.Minute})
		if err == nil {
			t.Fatal("unbound sudo reservation admitted: in-memory attribution must not grant durable authority")
		}
	})
}

// @spec system-credential-protection
// @ac AC-95
func TestSudoLegacyFenceRefuses(t *testing.T) {
	t.Run("system-credential-protection/AC-95", func(t *testing.T) {
		for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt} {
			t.Run(string(stage), func(t *testing.T) {
				f, _, p := accountFixture(t)
				sub := boundReserve(t, f, p, KindVerification)
				if err := f.StoreBase().Fence(context.Background(), sub.ID, stage, p); err == nil {
					t.Fatal("unbound SSH reservation passed sudo fence")
				}
				if _, err := f.StoreBase().Settle(context.Background(), sub.ID, OutcomeUnsupportedProfile); err != nil {
					t.Fatal(err)
				}
			})
		}
	})
}
