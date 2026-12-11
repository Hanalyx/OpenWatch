//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-111
func TestObservationSuppliedTransaction(t *testing.T) {
	t.Run("system-credential-protection/AC-111", func(t *testing.T) {
		f := newFixture(t)
		h, c := f.host(), f.cred("terminal-observer")
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		o, err := f.store.CaptureObservation(ctx, ObservationSelection{HostID: h, CredentialID: c, Consumer: ObservationCollector})
		if err != nil {
			t.Fatal(err)
		}
		tx, err := f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		// The caller's uncommitted revision change must be visible to the validator.
		if _, err = tx.Exec(ctx, "UPDATE hosts SET username='changed' WHERE id=$1", h); err != nil {
			t.Fatal(err)
		}
		called := false
		if err = f.store.WithObservationWriteWith(ctx, tx, o, func(w ObservationWrite) error {
			called = true
			if w.AccountValid() || w.EndpointValid() {
				t.Fatal("stale origin accepted")
			}
			_, e := w.DB().Exec(ctx, "UPDATE hosts SET display_name='staged' WHERE id=$1", h)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		if !called {
			t.Fatal("callback missing")
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var display *string
		if err = f.pool.QueryRow(ctx, "SELECT display_name FROM hosts WHERE id=$1", h).Scan(&display); err != nil {
			t.Fatal(err)
		}
		if display != nil && *display == "staged" {
			t.Fatal("callback committed outside caller transaction")
		}
	})
}
