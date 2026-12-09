package protectedmutation

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
)

// RecordFrozen resolves terminal commit uncertainty using only database work.
// Call it within the original MutationBudget.Record callback. It creates no budget,
// network attempt, frozen payload, writer identity or background retry task.
func (s *Store) RecordFrozen(ctx context.Context, c Claim, f FrozenTerminal) (FinalizeResult, error) {
	if !s.validFrozen(c, f) {
		return FinalizeResult{}, ErrInvalid
	}
	return recordFrozen(ctx, c, f, s.Lookup, s.Finalize)
}

type receiptLookup func(context.Context, Claim) (Receipt, bool, error)
type frozenFinalizer func(context.Context, Claim, FrozenTerminal) (FinalizeResult, error)

func recordFrozen(ctx context.Context, c Claim, f FrozenTerminal, lookup receiptLookup, finalize frozenFinalizer) (FinalizeResult, error) {
	if ctx == nil || c.state == nil || f.state == nil || f.state.claim != c.state || lookup == nil || finalize == nil {
		return FinalizeResult{}, ErrInvalid
	}
	deadline, ok := ctx.Deadline()
	if !ok || deadline.After(time.Unix(0, f.state.input.Bounds.End)) {
		return FinalizeResult{}, ErrInvalid
	}
	var last error
	for {
		if e := ctx.Err(); e != nil {
			return FinalizeResult{}, errors.Join(ErrRecordingUnknown, last, e)
		}
		receipt, found, e := lookup(ctx, c)
		if e == nil && found {
			if receipt.state == nil || !bytes.Equal(receipt.state.inputRaw, f.state.raw) {
				return FinalizeResult{}, ErrTerminalConflict
			}
			return FinalizeResult{Receipt: receipt, Replayed: true}, nil
		}
		if e == nil {
			result, writeErr := finalize(ctx, c, f)
			if writeErr == nil {
				return result, nil
			}
			e = writeErr
		}
		if errors.Is(e, ErrInvalid) || errors.Is(e, ErrTerminalConflict) || errors.Is(e, queue.ErrLeaseLost) {
			return FinalizeResult{}, e
		}
		// Envelope bytes that do not belong to their transaction fail the same
		// way on every attempt (system-remediation-evidence C-06), so retrying
		// only hides the cause behind the deadline. The outcome stays unknown
		// for reconciliation and the cause stays in the chain.
		if errors.Is(e, remediation.ErrEvidenceMismatch) {
			return FinalizeResult{}, errors.Join(ErrRecordingUnknown, e)
		}
		last = e
		// A fixed wait avoids spinning. Its parent remains the same recording scope.
		timer := time.NewTimer(10 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return FinalizeResult{}, errors.Join(ErrRecordingUnknown, last, ctx.Err())
		case <-timer.C:
		}
	}
}
