package protectedmutation

import (
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
)

// @spec system-kensa-evidence-key
// @ac AC-06
// An unusable key refuses with its own code before the catalog and dependency
// gates, so the operator sees the key's reason even while the reviewed catalog
// is closed. No observation is captured and nothing is composed.
func TestMutationKeyRefusalPrecedesCatalog(t *testing.T) {
	t.Run("system-kensa-evidence-key/AC-06", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c := fixtureCoordinator(t, f)
		want := &mutationresult.Refusal{Code: mutationresult.RefusalEvidenceKeyMissing, Message: "the Kensa evidence signing key /etc/openwatch/keys/kensa-evidence.key does not exist"}
		c.state.deps.Signing = Signing{Refused: want}
		prepared := 0
		c.state.prepare = func(*Operation) error { prepared++; return nil }
		claim, budget := f.claim(t)
		f.store.state.catalogReady = false
		f.store.state.dependencyReady = false
		op, e := c.Prepare(f.ctx, claim, budget)
		if op != nil {
			t.Cleanup(func() { _ = op.Close() })
		}
		var got *mutationresult.Refusal
		if !errors.As(e, &got) || got.Code != want.Code || got.Message != want.Message {
			t.Fatalf("Prepare = %v, want the key refusal %s before the catalog gate", e, want.Code)
		}
		if errors.Is(e, ErrCatalogUnavailable) || errors.Is(e, ErrDependencyUnavailable) {
			t.Fatalf("Prepare reached the catalog gate before the key refusal: %v", e)
		}
		if prepared != 0 || op == nil || op.state.origin != (credprotect.ObservationOrigin{}) {
			t.Fatal("the refused operation captured an observation or prepared an engine")
		}
		if reason := failureReason(e); reason != "unavailable" {
			t.Fatalf("closed reason %q, want unavailable", reason)
		}
	})
}
