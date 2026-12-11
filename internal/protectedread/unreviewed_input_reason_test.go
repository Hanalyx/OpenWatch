package protectedread_test

import (
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	pr "github.com/Hanalyx/openwatch/internal/protectedread"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// @spec system-credential-protection
// @ac AC-118
// A read refused because its input is not the reviewed one is a policy
// refusal, never a credential protection outage.
func TestReasonNamesUnreviewedInput(t *testing.T) {
	t.Run("system-credential-protection/AC-118", func(t *testing.T) {
		for _, err := range []error{
			owssh.ErrUnsupportedInvocation,
			errors.Join(owssh.ErrUnsupportedInvocation, errors.New("wrapped")),
		} {
			if got := pr.Reason(err); got != string(credprotect.FailurePolicyRefused) {
				t.Errorf("%v: reason %s, want %s", err, got, credprotect.FailurePolicyRefused)
			}
		}
	})
}
