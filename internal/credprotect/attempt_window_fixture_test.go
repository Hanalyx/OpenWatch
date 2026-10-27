//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-99
func TestAdapterWindowClockDrivesContexts(t *testing.T) {
	t.Run("system-credential-protection/AC-99", func(t *testing.T) {
		w, expire := NewAdapterFixtureWindow(t, context.Background())
		admission, stop, e := w.AdmissionContext(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		defer stop()
		work, done, e := w.WorkContext(context.Background())
		if e != nil {
			t.Fatal(e)
		}
		defer done()
		expire()
		if !errors.Is(w.CheckStart(context.Background()), ErrAdmissionWindowExpired) {
			t.Fatal("clock did not reach the admission boundary")
		}
		select {
		case <-admission.Done():
		case <-time.After(100 * time.Millisecond):
			t.Fatal("fixture clock did not expire admission context")
		}
		if work.Err() != nil {
			t.Fatal("admission-only clock expired work context")
		}
	})
}
