package ssh

import (
	"context"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

type recordingBudgetKey struct{}

func withRecordingBudget(ctx context.Context, b *credprotect.ReadBudget) context.Context {
	return context.WithValue(ctx, recordingBudgetKey{}, b)
}
func recordingBudget(ctx context.Context) *credprotect.ReadBudget {
	if ctx == nil {
		return nil
	}
	b, _ := ctx.Value(recordingBudgetKey{}).(*credprotect.ReadBudget)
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
