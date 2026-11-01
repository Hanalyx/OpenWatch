package scanterminal

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/Hanalyx/openwatch/internal/queue"
)

// RecordFrozen resolves terminal commit uncertainty using only database work.
// Call it within the original ReadBudget.Record callback. It creates no budget,
// network attempt, frozen payload, writer identity or background retry task.
func (s *Store) RecordFrozen(ctx context.Context, c ScanClaim, f FrozenTerminal) (FinalizeResult, error) {
	if !s.validFrozen(c, f) {
		return FinalizeResult{}, ErrInvalid
	}
	return recordFrozen(ctx, c, f, s.Lookup, s.Finalize)
}

type receiptLookup func(context.Context, ScanClaim) (Receipt, bool, error)
type frozenFinalizer func(context.Context, ScanClaim, FrozenTerminal) (FinalizeResult, error)

func recordFrozen(ctx context.Context, c ScanClaim, f FrozenTerminal, lookup receiptLookup, finalize frozenFinalizer) (FinalizeResult, error) {
	if ctx == nil || c.state == nil || f.state == nil || f.state.claim != c.state || lookup == nil || finalize == nil {
		return FinalizeResult{}, ErrInvalid
	}
	deadline, ok := ctx.Deadline()
	if !ok || deadline.After(timeFromNanos(f.state.request.End)) {
		return FinalizeResult{}, ErrInvalid
	}
	var last error
	for {
		if e := ctx.Err(); e != nil {
			return FinalizeResult{}, errors.Join(ErrRecordingUnknown, last, e)
		}
		receipt, found, e := lookup(ctx, c)
		if e == nil && found {
			if receipt.state == nil || !bytes.Equal(receipt.state.raw, f.state.raw) {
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
		if errors.Is(e, ErrInvalid) || errors.Is(e, ErrTerminalConflict) || errors.Is(e, ErrParentMissing) || errors.Is(e, queue.ErrLeaseLost) {
			return FinalizeResult{}, e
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
