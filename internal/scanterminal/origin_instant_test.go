package scanterminal

import (
	"errors"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-117
// The read's diagnostic carries the origin through JSON, so its capture time
// can come back in another time.Location than the sealed origin's. Freeze
// compares the instant, so the same origin freezes whatever the locations,
// and an origin one nanosecond off still refuses. The locations are set
// explicitly, so the result does not depend on the host's time zone.
func TestTerminalFreezeComparesOriginInstant(t *testing.T) {
	t.Run("system-credential-protection/AC-117", func(t *testing.T) {
		east := time.FixedZone("east", 5*60*60)
		for _, tc := range []struct {
			name   string
			shift  time.Duration
			refuse bool
		}{
			{"same_instant_other_location", 0, false},
			{"one_nanosecond_later", time.Nanosecond, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				s, _, j, ctx := fixture(t)
				in := completedInputs(t, s, j, ctx)
				d := in.diagnostic
				d.Origin.CapturedAt = d.Origin.CapturedAt.Add(tc.shift).In(east)
				_, e := freezeFinished(in.claim, in.ticket, in.origin, d, in.result, nil)
				if tc.refuse {
					if !errors.Is(e, ErrInvalid) {
						t.Fatalf("an origin captured %s later froze: %v", tc.shift, e)
					}
					return
				}
				if e != nil {
					t.Fatalf("the same origin with its capture time in %s refused: %v", east, e)
				}
			})
		}
	})
}
