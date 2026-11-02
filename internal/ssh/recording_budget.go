package ssh

import (
	"context"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

type recordingBudgetKey struct{}

// ownedBudget preserves one original work bound and cumulative recording ledger.
type ownedBudget interface {
	Window() (credprotect.AdmissionWindow, error)
	WorkContext() context.Context
	Record(func(context.Context) error) error
}

func withRecordingBudget(ctx context.Context, b ownedBudget) context.Context {
	return context.WithValue(ctx, recordingBudgetKey{}, b)
}
func recordingBudget(ctx context.Context) ownedBudget {
	if ctx == nil {
		return nil
	}
	b, _ := ctx.Value(recordingBudgetKey{}).(ownedBudget)
	return b
}
func recordOwned(ctx context.Context, fn func(context.Context) error) error {
	if b := recordingBudget(ctx); b != nil {
		return b.Record(func(record context.Context) error { return fn(withRecordingBudget(record, b)) })
	}
	record, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
	defer cancel()
	return fn(record)
}

// completeOwned preserves the caller context for standalone completion checks.
func completeOwned(ctx context.Context, fn func(context.Context) error) error {
	if recordingBudget(ctx) != nil {
		return recordOwned(ctx, fn)
	}
	check, cancel := context.WithTimeout(ctx, settleTimeout)
	defer cancel()
	return fn(check)
}

func mutationLaunchClock(ctx context.Context) bool {
	switch recordingBudget(ctx).(type) {
	case mutationOwnedBudget, *credprotect.MutationBudget:
		return true
	}
	return false
}
