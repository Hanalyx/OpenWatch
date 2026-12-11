//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-105
func TestLifecycleExpiryBound(t *testing.T) {
	t.Run("system-credential-protection/AC-105", func(t *testing.T) {
		f := newFixture(t)
		h := f.host()
		for i := range 101 {
			c := f.cred(fmt.Sprintf("batch-user-%03d", i))
			f.reserve(c, h, pw(1), KindVerification)
		}
		f.clock.Advance(6 * time.Minute)
		n, err := f.store.Expire(context.Background())
		if err != nil || n != 100 {
			t.Fatalf("first bounded expiry: count=%d err=%v; want exactly 100", n, err)
		}
		if got := f.count(`SELECT count(*) FROM credprotect_submissions WHERE outcome IS NULL`); got != 1 {
			t.Fatalf("remaining unresolved outcomes=%d; want 1", got)
		}
		n, err = f.store.Expire(context.Background())
		if err != nil || n != 1 {
			t.Fatalf("second bounded expiry: count=%d err=%v; want 1", n, err)
		}
		if got := f.count(`SELECT count(*) FROM credprotect_submissions WHERE slot_held`); got != 101 {
			t.Fatalf("expiry released slots: held=%d", got)
		}
	})
}
