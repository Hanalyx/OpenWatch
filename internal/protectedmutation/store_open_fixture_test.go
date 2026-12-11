//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
)

// connectCounter counts the engine's host connections.
type connectCounter struct{ connects atomic.Int32 }

func (h *connectCounter) Connect(ctx context.Context, c kensaapi.HostConfig) (kensaapi.Transport, error) {
	h.connects.Add(1)
	return (&signingHost{mode: "600", owner: "root", group: "root"}).Connect(ctx, c)
}

// @spec api-remediation
// @ac AC-28
// On the protected path the engine is composed per operation, over the
// configured Kensa store, when Prepare runs. A store that will not open
// refuses the operation with kensa_store_unavailable and the fixed message
// that names the runbook, never Kensa's text. Kensa's text stays in the
// error chain for the operation log. No engine is kept, the host is never
// contacted, and the store is left as it was: the same bytes and mode, and
// nothing new beside it.
func TestProtectedComposeStoreThatWillNotOpen(t *testing.T) {
	t.Run("api-remediation/AC-28", func(t *testing.T) {
		t.Setenv("KENSA_SIGNING_KEY", "")
		store := filepath.Join(t.TempDir(), "remediation.db")
		corrupt := bytes.Repeat([]byte("not a sqlite store "), 64)
		if e := os.WriteFile(store, corrupt, 0o600); e != nil {
			t.Fatal(e)
		}

		f := newStoreFixture(t, true)
		c := fixtureCoordinator(t, f)
		rule := signingRule(t)
		rule.ID = "mutation-fixture"
		c.state.selectVariant = func(*Operation) (*kensaapi.Rule, error) { return rule, nil }
		host := &connectCounter{}
		c.state.nativeFactory = func(*Operation) kensaapi.TransportFactory { return host }
		c.state.deps.NativeStorePath = store
		c.state.prepare = prepareNative

		claim, budget := f.claim(t)
		op, e := c.Prepare(f.ctx, claim, budget)
		if op != nil {
			t.Cleanup(func() { _ = op.Close() })
		}
		var refused *mutationresult.Refusal
		if !errors.As(e, &refused) || refused.Code != mutationresult.RefusalKensaStoreUnavailable || refused.Message != mutationresult.RefusalKensaStoreUnavailableMessage {
			t.Fatalf("Prepare = %v, want the kensa_store_unavailable refusal", e)
		}
		if !strings.Contains(refused.Message, "docs/runbooks/KENSA_REMEDIATION_STORE.md") {
			t.Fatalf("refusal message %q does not name the runbook", refused.Message)
		}
		for _, raw := range []string{"kensa:", "open store", store, "database"} {
			if strings.Contains(refused.Message, raw) {
				t.Errorf("refusal message %q carries raw text %q", refused.Message, raw)
			}
		}
		if !strings.Contains(e.Error(), "kensa: open store:") {
			t.Errorf("the operation's error %q lost Kensa's text, which the operation log reads", e)
		}
		if reason := failureReason(e); reason != "unavailable" {
			t.Errorf("closed reason %q, want unavailable", reason)
		}
		if n := host.connects.Load(); n != 0 {
			t.Errorf("the refused operation connected to the host %d times", n)
		}
		if op != nil && op.state.service != nil {
			t.Error("an engine over a store that will not open was kept")
		}

		after, e := os.ReadFile(store)
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Equal(after, corrupt) {
			t.Errorf("store changed: %d bytes, want the original %d", len(after), len(corrupt))
		}
		if info, e := os.Stat(store); e != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("store mode changed (%v), want 0600", e)
		}
		entries, e := os.ReadDir(filepath.Dir(store))
		if e != nil {
			t.Fatal(e)
		}
		if len(entries) != 1 || entries[0].Name() != filepath.Base(store) {
			names := make([]string, 0, len(entries))
			for _, d := range entries {
				names = append(names, d.Name())
			}
			t.Errorf("store directory holds %v, want only %s", names, filepath.Base(store))
		}
	})
}
