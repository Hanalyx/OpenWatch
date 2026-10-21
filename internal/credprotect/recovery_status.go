package credprotect

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// RecoveryState identifies an owner-related incident. Empty means no incident
// for that operation. Protection Mode remains separate and can still refuse it.
type RecoveryState string

const (
	RecoveryNone       RecoveryState = ""
	RecoveryContention RecoveryState = "contention"
	RecoveryDegraded   RecoveryState = "degraded"
	RecoveryRequired   RecoveryState = "recovery_required"
)

// AdmissionRefusal is the typed reason the observed reservation would refuse.
// It is reporting, not a grant: Reserve and Fence always check current state.
type AdmissionRefusal string

const (
	AdmissionAllowed       AdmissionRefusal = ""
	AdmissionPaused        AdmissionRefusal = "paused"
	AdmissionBlocked       AdmissionRefusal = "blocked"
	AdmissionLateralBlock  AdmissionRefusal = "lateral_block"
	AdmissionVerifying     AdmissionRefusal = "verifying"
	AdmissionNotVerifying  AdmissionRefusal = "not_verifying"
	AdmissionCooldown      AdmissionRefusal = "cooldown"
	AdmissionAllowanceUsed AdmissionRefusal = "allowance_used"
	AdmissionBinding       AdmissionRefusal = "binding"
	AdmissionSlotBusy      AdmissionRefusal = "slot_busy"
	AdmissionOverrideBound AdmissionRefusal = "override_bound"
	AdmissionPrerequisite  AdmissionRefusal = "recovery_prerequisite"
)

// OperationRecovery distinguishes live contention from an evidence-dependent
// halt and from admitted work at O=1. Blocking names the relevant submissions.
// Refusal follows reservation policy; State describes the owner incident even
// when another restriction, such as a block from expiry, also applies.
type OperationRecovery struct {
	State          RecoveryState
	Refusal        AdmissionRefusal
	Blocking       []uuid.UUID
	MayBePermanent bool
	Notice         string
}

// EvidenceSource is an adopted source of completion evidence.
type EvidenceSource string

const (
	EvidenceOwnerReport     EvidenceSource = "owner_report"
	EvidenceUntransmittable EvidenceSource = "untransmittable"
	EvidenceNativeProcess   EvidenceSource = "native_proc"
)

// EvidenceDisposition distinguishes an observation from a recorded proof.
type EvidenceDisposition string

const (
	EvidenceNotObserved EvidenceDisposition = "not_observed"
	EvidenceCandidate   EvidenceDisposition = "candidate"
	EvidenceUnavailable EvidenceDisposition = "unavailable"
)

// EvidenceReason explains a source observation without parsing error text.
type EvidenceReason string

const (
	EvidenceOwnerReportNeeded    EvidenceReason = "owner_outcome_needed"
	EvidenceDeadlinePending      EvidenceReason = "deadline_pending"
	EvidenceNeverPassed          EvidenceReason = "deadline_passed_unpassed"
	EvidencePassedFence          EvidenceReason = "fence_passed"
	EvidenceUntrackedFence       EvidenceReason = "fence_untracked"
	EvidenceLegacyOwner          EvidenceReason = "legacy_owner"
	EvidenceRegistrationMissing  EvidenceReason = "registration_missing"
	EvidenceRegistrationMismatch EvidenceReason = "registration_mismatch"
	EvidenceConflictingBoots     EvidenceReason = "conflicting_boot_registrations"
	EvidenceDomainMismatch       EvidenceReason = "local_domain_unavailable_or_mismatched"
	EvidenceProcessUnreadable    EvidenceReason = "process_identity_unreadable"
	EvidenceOwnerPresent         EvidenceReason = "owner_present"
	EvidenceDomainChanged        EvidenceReason = "domain_changed_during_check"
	EvidenceOwnerAbsent          EvidenceReason = "owner_absence_observed"
)

// EvidenceObservation says which source was checked and what it would need.
// Candidate observations never authorize release. The release operation must
// repeat its checks under its own locks and record proof in its transaction.
type EvidenceObservation struct {
	Source      EvidenceSource
	Tried       bool
	Disposition EvidenceDisposition
	Reason      EvidenceReason
}

// RecoverySubmission names shared evidence by durable IDs for later links.
// Owner is only the recorded registration, or the legacy recorded fields.
// No current domain fills a legacy gap. No secret or alias is returned.
type RecoverySubmission struct {
	ID            uuid.UUID
	Account       uuid.UUID
	Host          *uuid.UUID
	Credential    *uuid.UUID
	Kind          Kind
	Stage         string
	Deadline      time.Time
	SlotHeld      bool
	Overridden    bool
	FenceTracking string
	Owner         Owner
	Evidence      []EvidenceObservation
}

// RecoveryStatus is authoritative for the resolved account and projected as
// affected on Host. Each host query uses the same reservation conflict relation,
// across all secrets and methods. Distinct nonconflicting accounts stay separate.
// Ordinary and Verification can differ: one override permits ordinary work but
// refuses a new automatic verification. No API or consumer is wired here.
type RecoveryStatus struct {
	Account      uuid.UUID
	Host         uuid.UUID
	ObservedAt   time.Time
	Ordinary     OperationRecovery
	Verification OperationRecovery
	Submissions  []RecoverySubmission
}

const recoveryRequiredNotice = "Admission needs an accepted owner outcome or completion proof. " +
	"The halt may be permanent. Evidence can still arrive."
const recoveryDegradedNotice = "One overridden attempt remains unresolved. " +
	"A second unresolved stall can halt admission."

type nativeProofRefusal struct{ reason EvidenceReason }

func (e *nativeProofRefusal) Error() string { return fmt.Sprintf("%s: %s", ErrNotTerminated, e.reason) }
func (*nativeProofRefusal) Unwrap() error   { return ErrNotTerminated }

type recoveryRow struct {
	report RecoverySubmission
	stored submissionRow
}

func readRecoveryRows(ctx context.Context, tx pgx.Tx, t target) ([]recoveryRow, error) {
	rows, err := tx.Query(ctx, `SELECT s.id, s.identity_id, COALESCE(s.host_id,s.bound_host_id), COALESCE(s.credential_id,s.bound_credential_id), s.kind, s.stage,
  s.deadline, s.slot_held, s.ended_at IS NOT NULL, s.overridden_at IS NOT NULL, s.fence_tracking,
  s.owner_registration_id, s.owner_machine, s.owner_pid, s.owner_start,
  COALESCE(o.machine_id, s.owner_machine), COALESCE(o.boot_id, ''), COALESCE(o.pid_namespace, ''),
  COALESCE(o.pid, s.owner_pid), COALESCE(o.start_time, s.owner_start)
  FROM credprotect_submissions s
  LEFT JOIN credprotect_owner_registrations o ON o.id = s.owner_registration_id
  WHERE s.username = $1
   AND (s.slot_held OR (s.overridden_at IS NOT NULL AND s.ended_at IS NULL)) AND `+conflict+` ORDER BY s.id`, t.username, t.scope, string(t.class), &t.host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []recoveryRow
	for rows.Next() {
		var r recoveryRow
		p, b := &r.report, &r.stored
		if err := rows.Scan(&p.ID, &p.Account, &p.Host, &p.Credential, &p.Kind, &p.Stage, &p.Deadline, &p.SlotHeld, &b.ended, &p.Overridden, &p.FenceTracking,
			&b.ownerRegistration, &b.ownerMachine, &b.ownerPID, &b.ownerStart,
			&p.Owner.Machine, &p.Owner.BootID, &p.Owner.PIDNamespace, &p.Owner.PID, &p.Owner.Start); err != nil {
			return nil, err
		}
		if b.ended && p.SlotHeld {
			return nil, fmt.Errorf("%w: held submission %s is also marked ended", ErrInvalid, p.ID)
		}
		if b.ownerRegistration != nil {
			p.Owner.Registration = *b.ownerRegistration
		}
		b.id, b.deadline, b.tracking = p.ID, p.Deadline, p.FenceTracking
		out = append(out, r)
	}
	return out, rows.Err()
}

func typedAdmission(err error) (AdmissionRefusal, error) {
	for _, pair := range []struct {
		err    error
		reason AdmissionRefusal
	}{
		{ErrPaused, AdmissionPaused}, {ErrBlocked, AdmissionBlocked}, {ErrLateralBlock, AdmissionLateralBlock},
		{ErrVerifying, AdmissionVerifying}, {ErrNotVerifying, AdmissionNotVerifying}, {ErrCooldown, AdmissionCooldown},
		{ErrAllowanceUsed, AdmissionAllowanceUsed}, {ErrBinding, AdmissionBinding}, {ErrSlotBusy, AdmissionSlotBusy},
		{ErrOverrideBound, AdmissionOverrideBound}, {ErrRecoveryPrerequisite, AdmissionPrerequisite},
	} {
		if errors.Is(err, pair.err) {
			return pair.reason, nil
		}
	}
	if err != nil {
		return "", err
	}
	return AdmissionAllowed, nil
}

func (s *Store) readRecoveryStatus(ctx context.Context, tx pgx.Tx, t target, secret Secret, raw state, unresolved []uuid.UUID) (RecoveryStatus, state, error) {
	rows, err := readRecoveryRows(ctx, tx, t)
	if err != nil {
		return RecoveryStatus{}, state{}, err
	}
	request, err := readPendingRequest(ctx, tx, t.scope, secret)
	if err != nil {
		return RecoveryStatus{}, state{}, err
	}
	var prerequisiteErr error
	if request != nil && request.initial != nil {
		if request.prerequisite == nil {
			prerequisiteErr = ErrRecoveryPrerequisite
		} else {
			prerequisiteErr = prerequisiteHolds(ctx, tx, *request.initial, *request.prerequisite)
		}
		if _, err := typedAdmission(prerequisiteErr); err != nil {
			return RecoveryStatus{}, state{}, err
		}
	}
	var bindingErr error
	if t.class == ClassDirectory {
		bindingErr = checkBinding(ctx, tx, t)
		if _, err := typedAdmission(bindingErr); err != nil {
			return RecoveryStatus{}, state{}, err
		}
	}
	for i := range rows {
		r := &rows[i]
		r.report.Evidence = []EvidenceObservation{{Source: EvidenceOwnerReport, Disposition: EvidenceNotObserved, Reason: EvidenceOwnerReportNeeded}}
		// These checks are diagnostics only. They neither infer death from time nor
		// take several machine locks while reporting a set of conflicting owners.
		_, err := s.observeNativeAbsence(ctx, tx, r.stored)
		observation := EvidenceObservation{Source: EvidenceNativeProcess, Tried: true, Disposition: EvidenceCandidate, Reason: EvidenceOwnerAbsent}
		if err != nil {
			var refused *nativeProofRefusal
			if !errors.As(err, &refused) {
				return RecoveryStatus{}, state{}, err
			}
			observation.Disposition, observation.Reason = EvidenceUnavailable, refused.reason
		}
		r.report.Evidence = append(r.report.Evidence, observation)
	}
	// Sample after every database and kernel read, including locks waited on.
	now, err := s.now(ctx, tx)
	if err != nil {
		return RecoveryStatus{}, state{}, err
	}
	st := raw.atTime(now)
	report := RecoveryStatus{Account: t.scope, Host: t.host, ObservedAt: now}
	var held, expired, outstanding []uuid.UUID
	for _, r := range rows {
		p := r.report
		outstanding = append(outstanding, p.ID)
		evidence := EvidenceObservation{Source: EvidenceUntransmittable, Tried: true, Disposition: EvidenceUnavailable}
		switch {
		case p.FenceTracking == "passed":
			evidence.Reason = EvidencePassedFence
		case p.FenceTracking != "unpassed":
			evidence.Reason = EvidenceUntrackedFence
		case now.Before(p.Deadline):
			evidence.Reason = EvidenceDeadlinePending
		default:
			evidence.Disposition, evidence.Reason = EvidenceCandidate, EvidenceNeverPassed
		}
		p.Evidence = append(p.Evidence, evidence)
		report.Submissions = append(report.Submissions, p)
		if p.SlotHeld {
			held = append(held, p.ID)
			if !now.Before(p.Deadline) {
				expired = append(expired, p.ID)
			}
		}
	}
	operation := func(kind Kind) (OperationRecovery, error) {
		origin := OriginInitial
		if request != nil {
			origin = OriginOperator
		}
		boundErr := checkOverrideBound(unresolved, kind, origin, request)
		err := bindingErr
		if err == nil {
			err = refusal(st, kind)
		}
		modeEligible := err == nil
		if err == nil && len(held) > 0 {
			err = ErrSlotBusy
		}
		if err == nil && kind == KindVerification {
			err = prerequisiteErr
		}
		if err == nil {
			err = boundErr
		}
		reason, e := typedAdmission(err)
		if e != nil {
			return OperationRecovery{}, e
		}
		out := OperationRecovery{Refusal: reason}
		switch {
		case len(expired) > 0:
			out.State, out.Blocking = RecoveryRequired, append([]uuid.UUID(nil), outstanding...)
		case len(unresolved) > 1 || (modeEligible && boundErr != nil):
			out.State, out.Blocking = RecoveryRequired, append([]uuid.UUID(nil), unresolved...)
		case kind == KindVerification && modeEligible && prerequisiteErr != nil:
			out.State = RecoveryRequired
			if request != nil && request.initial != nil {
				out.Blocking = []uuid.UUID{*request.initial}
			}
		case modeEligible && len(held) > 0:
			out.State, out.Blocking = RecoveryContention, append([]uuid.UUID(nil), held...)
		case err == nil && len(unresolved) == 1:
			out.State, out.Blocking = RecoveryDegraded, append([]uuid.UUID(nil), unresolved...)
		}
		if out.State == RecoveryRequired {
			out.MayBePermanent = true
			out.Notice = recoveryRequiredNotice
		}
		if out.State == RecoveryDegraded {
			out.Notice = recoveryDegradedNotice
		}
		return out, nil
	}
	if report.Ordinary, err = operation(KindOrdinary); err != nil {
		return RecoveryStatus{}, state{}, err
	}
	if report.Verification, err = operation(KindVerification); err != nil {
		return RecoveryStatus{}, state{}, err
	}
	return report, st, nil
}
