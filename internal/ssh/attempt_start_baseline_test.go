//go:build openwatch_adapter_fixture

package ssh

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
)

// @spec system-ssh-connectivity
// @ac AC-62
func TestAttemptPostReserveStartWindow(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-62", func(t *testing.T) {
		f, p, o, got := attemptProbe(t)
		attemptSeedActive(t, f, p)
		window := attemptNewStartWindow(t)
		var id string
		var settlements atomic.Int32
		o.Protection = attemptProbeProtection{Protection: f.store, reserveAfter: func(s credprotect.Submission, e error) {
			if e == nil {
				id = s.ID.String()
				window.expire()
			}
		}, beforeSettle: func(_ uuid.UUID, _ credprotect.Outcome) { settlements.Add(1) }}
		c, r, e := attemptStartBridgeDial(t, context.Background(), f, p, o, window)
		if c != nil {
			defer c.Close()
		}
		got.mu.Lock()
		tcp := got.connections
		got.mu.Unlock()
		var count int
		if qe := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM credprotect_submissions WHERE id::text=$1 AND ended_reason='owner' AND outcome='not_submitted' AND NOT slot_held`, id).Scan(&count); qe != nil {
			t.Fatal(qe)
		}
		if c != nil || e == nil || tcp != 0 || got.secretBearing() != 0 || !r.Reserved || r.Submission.String() != id || r.Outcome != credprotect.OutcomeNotSubmitted || settlements.Load() != 1 || count != 1 {
			t.Fatalf("expired post-reservation start: tcp=%d writes=%d reserved=%v outcome=%s settles=%d retained=%d err=%v", tcp, got.secretBearing(), r.Reserved, r.Outcome, settlements.Load(), count, e)
		}
	})
}
