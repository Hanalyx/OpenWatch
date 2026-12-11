package protectedmutation

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
)

func fixtureSigningCompose(compose func() error) (string, error) { return "k", compose() }

// @spec system-kensa-executor
// @ac AC-37
func TestMutationProtectedConstruction(t *testing.T) {
	t.Run("system-kensa-executor/AC-37", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		for _, bad := range []string{"nil-context", "nil-policy", "nil-known-hosts", "relative-native", "memory-native", "memory-uri", "compose-and-refused", "compose-without-key-id", "key-id-without-compose", "refused-with-key-id", "refused-unknown-code"} {
			t.Run(bad, func(t *testing.T) {
				d := c.state.deps
				ctx := context.Background()
				switch bad {
				case "nil-context":
					ctx = nil
				case "nil-policy":
					d.Policy = (*fixturePolicy)(nil)
				case "nil-known-hosts":
					d.KnownHosts = (*knownhosts.Store)(nil)
				case "relative-native":
					d.NativeStorePath = "native.sqlite"
				case "memory-uri":
					d.NativeStorePath = "/tmp/native.sqlite?mode=memory&cache=shared"
				case "memory-native":
					d.NativeStorePath = ":memory:"
				case "compose-and-refused":
					d.Signing = Signing{KeyID: "k", Compose: fixtureSigningCompose, Refused: &mutationresult.Refusal{Code: mutationresult.RefusalEvidenceKeyMissing, Message: missingKeyMessage}}
				case "compose-without-key-id":
					d.Signing = Signing{Compose: fixtureSigningCompose}
				case "key-id-without-compose":
					d.Signing = Signing{KeyID: "k"}
				case "refused-with-key-id":
					d.Signing = Signing{KeyID: "k", Refused: &mutationresult.Refusal{Code: mutationresult.RefusalEvidenceKeyMissing, Message: missingKeyMessage}}
				case "refused-unknown-code":
					d.Signing = Signing{Refused: &mutationresult.Refusal{Code: "made_up", Message: "made up"}}
				}
				if next, e := NewCoordinator(ctx, d); e == nil {
					if next != nil {
						_ = next.Close()
					}
					t.Fatal("invalid protected composition accepted")
				}
			})
		}
		out, _ := op.Finish(context.Canceled)
		other := newStoreFixture(t, true)
		_, _, foreign := fixtureOperation(t, other)
		if _, e := f.store.FreezeTerminal(foreign, out); e == nil {
			t.Fatal("foreign claim sealed")
		}
		if _, e := other.store.FreezeTerminal(foreign, out); e == nil {
			t.Fatal("foreign outcome sealed")
		}
		if _, e := f.store.FreezeUnstarted(claim, claim.state.budget, context.Canceled); e == nil {
			t.Fatal("registered operation replaced")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-37
func TestMutationOwnerRetainsDroppedHandle(t *testing.T) {
	t.Run("system-kensa-executor/AC-37", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, _ := fixtureOperation(t, f)
		owned := op.state
		// Losing or zeroing the public handle cannot detach work from its owner.
		*op = Operation{}
		_ = c.Close()
		owned.mu.Lock()
		closed := owned.closed
		owned.mu.Unlock()
		if !closed || owned.work.Err() == nil {
			t.Fatal("public handle detached coordinator cleanup")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-37
func TestMutationStoreRejectsForeignObservationDatabase(t *testing.T) {
	t.Run("system-kensa-executor/AC-37", func(t *testing.T) {
		f := newStoreFixture(t, true)
		foreign := dbtest.FreshPool(t)
		dependencies := f.store.state.deps
		dependencies.Pool = foreign
		if _, e := New(dependencies); e == nil {
			t.Fatal("mutation Store accepted observations from a foreign database")
		}
	})
}
