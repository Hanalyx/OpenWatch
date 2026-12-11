package protectedmutation

import (
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// @spec system-sudo-refusal-reason
// @ac AC-04
// Remediation and rollback commands record the owned client's fixed reason
// as the command evidence and the outcome's primary reason.
func TestMutationFailureReasonNamesSudoRefusal(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-04", func(t *testing.T) {
		for reason, sentinel := range map[credprotect.FailureReason]error{credprotect.FailureSudoPasswordRequired: owssh.ErrSudoPasswordRequired, credprotect.FailureSudoRefused: owssh.ErrSudoRefused} {
			e := credprotect.NewAttemptFailure(reason, errors.Join(owssh.ErrExecutionNotEstablished, sentinel), nil)
			if got := failureReason(e); got != string(reason) {
				t.Fatalf("failureReason=%q want %q", got, reason)
			}
			if _, facts := joinFailure(e); facts.PrimaryReason != string(reason) {
				t.Fatalf("primary reason=%q want %q", facts.PrimaryReason, reason)
			}
		}
	})
}
