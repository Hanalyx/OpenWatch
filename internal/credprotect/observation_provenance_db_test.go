//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-117
// Capture stores its time in UTC whatever location the clock answers in, so
// the sealed origin and every copy read back from JSON agree.
func TestObservationCaptureIsUTC(t *testing.T) {
	t.Run("system-credential-protection/AC-117", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		at := time.Date(2026, 10, 14, 17, 0, 0, 0, time.FixedZone("east", 5*60*60))
		f.clock.mu.Lock()
		f.clock.t = at
		f.clock.mu.Unlock()
		o, e := f.store.CaptureObservation(ctx, ObservationSelection{HostID: f.host(), Consumer: ObservationBanner})
		if e != nil {
			t.Fatal(e)
		}
		got := o.Provenance().CapturedAt
		if got.Location() != time.UTC || !got.Equal(at) {
			t.Fatalf("captured_at %v in %v, want %v in UTC", got, got.Location(), at.UTC())
		}
	})
}
