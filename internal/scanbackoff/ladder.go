package scanbackoff

import "time"

const MaxBackoff = 24 * time.Hour

// transientBackoff returns the suppression interval for the given
// post-increment consecutive_failures value. Pure function for
// unit-testability — no clock dependency, no DB access.
//
// Spec: system-worker-subcommand C-05 / AC-04 / AC-10.
func transientBackoff(consecutiveFailures int) time.Duration {
	switch consecutiveFailures {
	case 1:
		return 1 * time.Minute
	case 2:
		return 2 * time.Minute
	case 3:
		return 4 * time.Minute
	case 4:
		return 8 * time.Minute
	case 5:
		return 16 * time.Minute
	default:
		// f <= 0 should not happen (UPSERT always increments to >= 1).
		// f >= 6 hits the 24h ceiling.
		if consecutiveFailures <= 0 {
			return 0
		}
		return MaxBackoff
	}
}
