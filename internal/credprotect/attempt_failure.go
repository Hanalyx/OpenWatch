package credprotect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// FailureReason reports a refusal without granting admission or exposing causes.
type FailureReason string

const (
	FailureBlocked                 FailureReason = "blocked"
	FailurePaused                  FailureReason = "paused"
	FailureVerifying               FailureReason = "verifying"
	FailureNotVerifying            FailureReason = "not_verifying"
	FailureSlotBusy                FailureReason = "slot_busy"
	FailureCooldown                FailureReason = "cooldown"
	FailureAllowanceUsed           FailureReason = "allowance_used"
	FailureRecoveryRequired        FailureReason = "recovery_required"
	FailureNoProfile               FailureReason = "no_profile"
	FailureAccountChanged          FailureReason = "account_changed"
	FailureProtectionUnavailable   FailureReason = "protection_unavailable"
	FailureHostKeyRefused          FailureReason = "host_key_refused"
	FailureTransport               FailureReason = "transport"
	FailureCanceled                FailureReason = "canceled"
	FailureAuthUnsuccessful        FailureReason = "auth_unsuccessful"
	FailureUnsupportedProfile      FailureReason = "unsupported_profile"
	FailureNotRecorded             FailureReason = "not_recorded"
	FailureMethodNotOffered        FailureReason = "method_not_offered"
	FailureLocalDecryptFailed      FailureReason = "local_decrypt_failed"
	FailureInvalidKey              FailureReason = "invalid_key"
	FailureWeakKey                 FailureReason = "weak_key"
	FailureExecutionNotEstablished FailureReason = "execution_not_established"
	FailureAdmissionExpired        FailureReason = "admission_expired"
	FailurePolicyRefused           FailureReason = "policy_refused"
	// FailureSudoPasswordRequired and FailureSudoRefused narrow
	// execution_not_established for a cached sudo refusal before the command
	// ran: sudo on the host needs a password and OpenWatch sent none.
	FailureSudoPasswordRequired FailureReason = "sudo_password_required"
	FailureSudoRefused          FailureReason = "sudo_refused"
)

// AttemptFailure keeps reporting separate from store and transport authority.
// Its inner cause retains error identity but is never formatted or serialized.
type AttemptFailure struct {
	Reason   FailureReason
	Recovery *OperationRecovery
	cause    error
}

func validFailure(r FailureReason) bool {
	switch r {
	case FailureBlocked, FailurePaused, FailureVerifying, FailureNotVerifying, FailureSlotBusy, FailureCooldown, FailureAllowanceUsed, FailureRecoveryRequired, FailureNoProfile, FailureAccountChanged, FailureProtectionUnavailable, FailureHostKeyRefused, FailureTransport, FailureCanceled, FailureAuthUnsuccessful, FailureUnsupportedProfile, FailureNotRecorded, FailureMethodNotOffered, FailureLocalDecryptFailed, FailureInvalidKey, FailureWeakKey, FailureExecutionNotEstablished, FailureAdmissionExpired, FailurePolicyRefused, FailureSudoPasswordRequired, FailureSudoRefused:
		return true
	}
	return false
}

// NewAttemptFailure owns its diagnostic copy and accepts only known codes.
func NewAttemptFailure(reason FailureReason, cause error, detail *OperationRecovery) *AttemptFailure {
	if !validFailure(reason) {
		reason = FailurePolicyRefused
	}
	f := &AttemptFailure{Reason: reason, cause: cause}
	if detail != nil {
		d := *detail
		d.Blocking = append(d.Blocking[:0:0], detail.Blocking...)
		f.Recovery = &d
	}
	return f
}
func (f *AttemptFailure) Error() string              { return "attempt refused: " + string(f.Reason) }
func (f *AttemptFailure) Unwrap() error              { return f.cause }
func (f *AttemptFailure) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, f.Error()) }
func (f *AttemptFailure) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Reason   FailureReason      `json:"reason"`
		Recovery *OperationRecovery `json:"recovery,omitempty"`
	}{f.Reason, f.Recovery})
}

// RefusalReason is shared store-error reporting. It never authorizes a retry.
func RefusalReason(e error) FailureReason {
	var known *AttemptFailure
	if errors.As(e, &known) {
		return known.Reason
	}
	switch {
	case errors.Is(e, ErrAdmissionWindowExpired):
		return FailureAdmissionExpired
	case errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded):
		return FailureCanceled
	case errors.Is(e, ErrPaused):
		return FailurePaused
	case errors.Is(e, ErrBlocked) || errors.Is(e, ErrLateralBlock):
		return FailureBlocked
	case errors.Is(e, ErrVerifying):
		return FailureVerifying
	case errors.Is(e, ErrNotVerifying):
		return FailureNotVerifying
	case errors.Is(e, ErrSlotBusy):
		return FailureSlotBusy
	case errors.Is(e, ErrCooldown):
		return FailureCooldown
	case errors.Is(e, ErrAllowanceUsed):
		return FailureAllowanceUsed
	case errors.Is(e, ErrOverrideBound) || errors.Is(e, ErrRecoveryPrerequisite):
		return FailureRecoveryRequired
	case errors.Is(e, ErrAccountSnapshotChanged) || errors.Is(e, ErrClassificationChanged) || errors.Is(e, ErrAccountBindingMissing) || errors.Is(e, ErrBinding):
		return FailureAccountChanged
	case errors.Is(e, ErrSudoProfileUnavailable) || errors.Is(e, ErrSudoProfileStale) || errors.Is(e, ErrSudoEvidenceUnavailable):
		return FailureNoProfile
	case errors.Is(e, ErrLocalKeyDecryptFailed):
		return FailureLocalDecryptFailed
	case errors.Is(e, ErrInvalid):
		return FailurePolicyRefused
	default:
		return FailureProtectionUnavailable
	}
}

// ProtectionDeferred identifies scheduling deferrals, never permission to retry.
// Transport and authentication outcomes keep their existing failure handling.
func ProtectionDeferred(err error) bool {
	var failure *AttemptFailure
	if !errors.As(err, &failure) {
		return false
	}
	switch failure.Reason {
	case FailureBlocked, FailurePaused, FailureVerifying, FailureNotVerifying,
		FailureSlotBusy, FailureCooldown, FailureAllowanceUsed, FailureRecoveryRequired,
		FailureNoProfile, FailureAccountChanged, FailureProtectionUnavailable,
		FailureAdmissionExpired, FailurePolicyRefused, FailureUnsupportedProfile:
		return true
	default:
		return false
	}
}
