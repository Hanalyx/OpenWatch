package sshprivilege

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// @spec system-liveness-loop
// @ac AC-37
func TestProtectedProbeMissingComposition(t *testing.T) {
	t.Run("system-liveness-loop/AC-37", func(t *testing.T) {
		probe := ProtectedProbe(nil)
		result := probe(context.Background(), credprotect.ObservationOrigin{}, nil, time.Second)
		if result.Evaluation != credprotect.ObservationNotEvaluated || result.OK || result.Err == nil || result.Reason != "protection_unavailable" {
			t.Fatal("missing composition became a privilege observation")
		}
	})
}
