package protectedread_test

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	pr "github.com/Hanalyx/openwatch/internal/protectedread"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// @spec system-credential-protection
// @ac AC-109
func TestReadReasonPreservesBoundary(t *testing.T) {
	t.Run("system-credential-protection/AC-109", func(t *testing.T) {
		for _, tc := range []struct {
			err    error
			reason string
		}{
			{owssh.ErrExecutionNotEstablished, "execution_not_established"},
			{owssh.ErrManifest, "policy_refused"},
			{owssh.ErrNotRecorded, "not_recorded"},
			{credprotect.NewAttemptFailure(credprotect.FailureSlotBusy, errors.Join(credprotect.ErrSlotBusy, context.DeadlineExceeded), nil), "slot_busy"},
			{context.Canceled, "canceled"},
			{credprotect.ErrAdmissionWindowExpired, "admission_expired"},
		} {
			if got := pr.Reason(tc.err); got != tc.reason {
				t.Errorf("%v: got %s want %s", tc.err, got, tc.reason)
			}
		}
	})
}
