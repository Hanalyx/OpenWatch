package sshprivilege

import (
	"context"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/liveness"
	"github.com/Hanalyx/openwatch/internal/protectedread"
)

// ProtectedProbe uses the coordinator's origin and budget for cached-only
// privilege evidence. Missing composition returns a failing factory.
func ProtectedProbe(reads *protectedread.Service) liveness.ProtectedPrivilegeProbeFunc {
	return func(ctx context.Context, origin credprotect.ObservationOrigin, budget *credprotect.ReadBudget, timeout time.Duration) liveness.PrivilegeObservation {
		result := liveness.PrivilegeObservation{Evaluation: credprotect.ObservationNotEvaluated}
		if reads == nil {
			result.Err = credprotect.ErrProcessUnavailable
			result.Reason = string(credprotect.FailureProtectionUnavailable)
			return result
		}
		operation, _, err := reads.Begin(ctx, protectedread.Request{Origin: origin, Consumer: protectedread.Liveness, NetworkTimeout: timeout, Budget: budget})
		if err != nil {
			result.Err = err
			result.Reason = protectedread.Reason(err)
			return result
		}
		defer func() { _ = operation.Close() }()
		observed, err := operation.Read(ctx, protectedread.PrivilegeTrue)
		result.Hints = operation.Hints()
		result.Evaluation, result.Reason, result.Err = observed.Evaluation, observed.Reason, err
		if observed.Evaluation == credprotect.ObservationEvaluated && observed.Sudo != nil && observed.Sudo.Command.ExitStatus != nil {
			result.OK = *observed.Sudo.Command.ExitStatus == 0
		}
		return result
	}
}
