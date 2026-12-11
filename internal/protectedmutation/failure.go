package protectedmutation

import (
	"context"
	"errors"
	"reflect"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

var ErrEnginePanic = errors.New("mutation: engine panic")
var ErrPreEntryBusy = errors.New("mutation: host busy before entry")

type sealedFailure struct {
	reason             string
	causes, identities []error
	facts              mutationresult.ErrorFacts
}

func (e *sealedFailure) Error() string   { return "mutation: " + e.reason }
func (e *sealedFailure) Unwrap() []error { return append([]error(nil), e.causes...) }
func (e *sealedFailure) Is(target error) bool {
	if target == nil || !reflect.TypeOf(target).Comparable() {
		return false
	}
	for _, v := range e.identities {
		if reflect.TypeOf(v).Comparable() && v == target {
			return true
		}
	}
	return false
}
func captureIdentities(err error, depth int) []error {
	if err == nil || depth > 64 {
		return nil
	}
	r := []error{err}
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range many.Unwrap() {
			r = append(r, captureIdentities(e, depth+1)...)
		}
	} else if one, ok := err.(interface{ Unwrap() error }); ok {
		r = append(r, captureIdentities(one.Unwrap(), depth+1)...)
	}
	for _, target := range []error{context.Canceled, context.DeadlineExceeded, owssh.ErrNotRecorded} {
		if errors.Is(err, target) {
			r = append(r, target)
		}
	}
	return r
}
func failureReason(e error) string {
	if e == nil {
		return ""
	}
	var f *credprotect.AttemptFailure
	if errors.Is(e, owssh.ErrNotRecorded) || errors.Is(e, ErrRecordingUnknown) || errors.Is(e, ErrEvidenceUnavailable) || errors.As(e, &f) && f.Reason == credprotect.FailureNotRecorded {
		return "not_recorded"
	}
	if errors.Is(e, ErrEntryCommitUnknown) {
		return "recording_unknown"
	}
	var refused *mutationresult.Refusal
	if errors.As(e, &refused) {
		return "unavailable"
	}
	if errors.Is(e, ErrGuardLost) {
		return "guard_lost"
	}
	if errors.Is(e, context.Canceled) {
		return "canceled"
	}
	if errors.As(e, &f) && f.Reason == credprotect.FailureSlotBusy {
		return "slot_busy"
	}
	if errors.Is(e, context.DeadlineExceeded) {
		return "timeout"
	}
	if errors.Is(e, ErrCatalogUnavailable) || errors.Is(e, ErrDependencyUnavailable) || errors.Is(e, ErrSigningUnavailable) || errors.Is(e, ErrSigningKeyChanged) {
		return "unavailable"
	}
	if errors.Is(e, ErrPreEntryBusy) {
		return "slot_busy"
	}
	if errors.As(e, &f) {
		return string(f.Reason)
	}
	return "engine_failed"
}
func joinFailure(causes ...error) (error, mutationresult.ErrorFacts) {
	var real, ids []error
	facts := mutationresult.ErrorFacts{}
	for _, e := range causes {
		if e == nil {
			continue
		}
		real = append(real, e)
		var prior mutationresult.ErrorFacts
		if sealed, ok := e.(*sealedFailure); ok {
			ids = append(ids, sealed.identities...)
			prior = sealed.facts
		} else {
			ids = append(ids, captureIdentities(e, 0)...)
			prior.PrimaryReason = failureReason(e)
			prior.NotRecorded = prior.PrimaryReason == "not_recorded"
			prior.Canceled = errors.Is(e, context.Canceled)
			prior.TimedOut = errors.Is(e, context.DeadlineExceeded)
			var refused *mutationresult.Refusal
			if errors.As(e, &refused) && refused.Valid() {
				copied := *refused
				prior.Refusal = &copied
			}
		}
		if facts.Refusal == nil && prior.Refusal != nil {
			copied := *prior.Refusal
			facts.Refusal = &copied
		}
		reason := prior.PrimaryReason
		facts.Codes = append(facts.Codes, reason)
		if facts.PrimaryReason == "" || reason == "not_recorded" {
			facts.PrimaryReason = reason
		}
		facts.NotRecorded = facts.NotRecorded || prior.NotRecorded
		facts.Canceled = facts.Canceled || prior.Canceled
		facts.TimedOut = facts.TimedOut || prior.TimedOut
	}
	if len(real) == 0 {
		return nil, facts
	}
	return &sealedFailure{facts.PrimaryReason, real, ids, facts}, facts
}
