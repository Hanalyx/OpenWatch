//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-109
func TestObservationProcessStore(t *testing.T) {
	t.Run("system-credential-protection/AC-109", func(t *testing.T) {
		var absent *Process
		if absent.Observations() != nil {
			t.Fatal("absent process supplied a store")
		}
		f := newFixture(t)
		store := f.StoreBase()
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		p, err := startProcess(ctx, store, fixtureKeyring.wrapper, make(chan time.Time))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		admission, err := p.Admission()
		if err != nil || p.Observations() != store || admission.Store != p.Observations() {
			t.Fatal("composition changed observation authority", err)
		}
		cancel()
		if _, err = p.Admission(); !errors.Is(err, ErrProcessUnavailable) {
			t.Fatal("canceled process admitted", err)
		}
		if p.Observations() != store {
			t.Fatal("cancellation cut off final observations")
		}
		p.Close()
		if p.Observations() != store {
			t.Fatal("shutdown changed store identity")
		}
	})
}
