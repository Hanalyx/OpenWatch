package credprotect

import (
	"context"
	"crypto/rand"
	"errors"
	"math/big"
	"reflect"
	"time"
)

// AttemptStore exposes observation and reservation, never a network executor.
type AttemptStore interface {
	Status(context.Context, PreparedAuthentication) (Status, error)
	Reserve(context.Context, Request) (Submission, error)
}

// Requirement fixes which submission kinds a caller may request.
type Requirement uint8

const (
	AutomaticSSH Requirement = iota + 1
	RequireActive
	RequireVerification
)

// AttemptPolicy selects kind and waits only before a real reservation exists.
// One instance may serve concurrent calls; all budgets and backoff are per call.
type AttemptPolicy struct {
	store AttemptStore
	pause func(context.Context, time.Duration) error
}

// NewAttemptPolicy binds the authoritative store. It starts no background work.
func NewAttemptPolicy(store AttemptStore) (*AttemptPolicy, error) {
	if store == nil {
		return nil, ErrInvalid
	}
	v := reflect.ValueOf(store)
	if v.Kind() == reflect.Pointer && v.IsNil() {
		return nil, ErrInvalid
	}
	return &AttemptPolicy{store: store, pause: attemptPause}, nil
}
func attemptPause(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
func validAttempt(r Request, need Requirement) bool {
	if need != AutomaticSSH && need != RequireActive && need != RequireVerification {
		return false
	}
	if r.Stage == "ssh" {
		return r.Sudo == nil
	}
	if r.Stage != "sudo" || r.Sudo == nil {
		return false
	}
	return need == RequireActive && r.Sudo.Descriptor.Purpose == SudoCommand || need == RequireVerification && r.Sudo.Descriptor.Purpose == SudoVerify
}
func chooseAttempt(st Status, need Requirement) (Kind, error) {
	switch st.Mode {
	case ModePaused:
		return "", ErrPaused
	case ModeBlocked:
		if st.Recovery.Ordinary.Refusal == AdmissionLateralBlock {
			return "", ErrLateralBlock
		}
		return "", ErrBlocked
	case ModeActive:
		if need == RequireVerification {
			return "", ErrNotVerifying
		}
		return KindOrdinary, nil
	case ModeVerifying:
		if need == RequireActive {
			return "", ErrVerifying
		}
		return KindVerification, nil
	default:
		return "", ErrInvalid
	}
}
func operationFor(st Status, k Kind) OperationRecovery {
	if k == KindVerification {
		return st.Recovery.Verification
	}
	return st.Recovery.Ordinary
}

// Reserve returns only the store's committed submission. Once that succeeds,
// no later deadline check here may hide it from the owning transport.
func (p *AttemptPolicy) Reserve(ctx context.Context, r Request, need Requirement, w AdmissionWindow) (Submission, error) {
	if p == nil || p.store == nil || !validAttempt(r, need) {
		return Submission{}, NewAttemptFailure(FailurePolicyRefused, ErrInvalid, nil)
	}
	admission, cancel, e := w.AdmissionContext(ctx)
	if e != nil {
		return Submission{}, NewAttemptFailure(RefusalReason(e), e, nil)
	}
	defer cancel()
	delay := 250 * time.Millisecond
	var last error
	var detail OperationRecovery
	churn := 0
	// Preserve a confirmed contention when its own admission bound ends. A
	// separately canceled caller or an earlier caller deadline still wins.
	failed := func(err error) (Submission, error) {
		cause := errors.Join(last, err)
		var report *OperationRecovery
		if last != nil {
			report = &detail
		}
		if errors.Is(last, ErrSlotBusy) && (errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrAdmissionWindowExpired)) && w.contentionWindowExpired(ctx) {
			return Submission{}, NewAttemptFailure(FailureSlotBusy, cause, report)
		}
		if caller := w.checkParent(ctx); caller != nil {
			return Submission{}, NewAttemptFailure(RefusalReason(caller), errors.Join(cause, caller), report)
		}
		if last != nil && w.remaining() <= 0 {
			return Submission{}, NewAttemptFailure(RefusalReason(last), cause, report)
		}
		return Submission{}, NewAttemptFailure(RefusalReason(err), cause, report)
	}
	for {
		if e = w.CheckStart(admission); e != nil {
			return failed(e)
		}
		st, err := p.store.Status(admission, r.Authentication)
		if err != nil {
			return failed(err)
		}
		kind, err := chooseAttempt(st, need)
		if err != nil {
			reportingKind := KindOrdinary
			if need == RequireVerification {
				reportingKind = KindVerification
			}
			report := operationFor(st, reportingKind)
			return Submission{}, NewAttemptFailure(RefusalReason(err), err, &report)
		}
		r.Kind = kind
		detail = operationFor(st, kind)
		sub, err := p.store.Reserve(admission, r)
		if err == nil {
			return sub, nil
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, ErrAdmissionWindowExpired) {
			return failed(err)
		}
		last = err
		switch {
		case errors.Is(err, ErrVerifying) || errors.Is(err, ErrNotVerifying):
			churn++
			if churn < 2 {
				continue
			}
		case errors.Is(err, ErrSlotBusy):
			fresh, se := p.store.Status(admission, r.Authentication)
			if se != nil {
				return failed(se)
			}
			selected, se := chooseAttempt(fresh, need)
			if se != nil {
				reportKind := KindOrdinary
				if need == RequireVerification {
					reportKind = KindVerification
				}
				detail = operationFor(fresh, reportKind)
				return Submission{}, NewAttemptFailure(RefusalReason(se), errors.Join(err, se), &detail)
			}
			detail = operationFor(fresh, selected)
			if detail.State == RecoveryRequired {
				return Submission{}, NewAttemptFailure(FailureRecoveryRequired, err, &detail)
			}
			if detail.State != RecoveryContention {
				if detail.Refusal == AdmissionAllowed {
					continue
				}
				observed := observedRefusal(detail.Refusal)
				return Submission{}, NewAttemptFailure(RefusalReason(observed), errors.Join(err, observed), &detail)
			}
		default:
			return Submission{}, NewAttemptFailure(RefusalReason(err), err, &detail)
		}
		upper := min(delay+delay/4, 5*time.Second)
		pause := delay
		if upper > delay {
			jitter, err := rand.Int(rand.Reader, big.NewInt(int64(upper-delay)+1))
			if err != nil {
				return Submission{}, NewAttemptFailure(FailureProtectionUnavailable, err, &detail)
			}
			pause += time.Duration(jitter.Int64())
		}
		pause = min(pause, w.remaining())
		if pause <= 0 {
			continue
		}
		if err = p.pause(admission, pause); err != nil {
			return failed(err)
		}
		delay = min(delay*2, 5*time.Second)
	}
}

func observedRefusal(reason AdmissionRefusal) error {
	switch reason {
	case AdmissionPaused:
		return ErrPaused
	case AdmissionBlocked:
		return ErrBlocked
	case AdmissionLateralBlock:
		return ErrLateralBlock
	case AdmissionVerifying:
		return ErrVerifying
	case AdmissionNotVerifying:
		return ErrNotVerifying
	case AdmissionCooldown:
		return ErrCooldown
	case AdmissionAllowanceUsed:
		return ErrAllowanceUsed
	case AdmissionBinding:
		return ErrBinding
	case AdmissionSlotBusy:
		return ErrSlotBusy
	case AdmissionOverrideBound:
		return ErrOverrideBound
	case AdmissionPrerequisite:
		return ErrRecoveryPrerequisite
	default:
		return ErrInvalid
	}
}
