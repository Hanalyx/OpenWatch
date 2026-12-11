package kensa

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// @spec system-kensa-executor
// @ac AC-30
func TestKensaRecordingFailureKeepsCancellationIdentity(t *testing.T) {
	t.Run("system-kensa-executor/AC-30", func(t *testing.T) {
		f := newOwnedReadFixture(t)
		op := f.begin(t, ScanRead)
		cause := credprotect.NewAttemptFailure(credprotect.FailureNotRecorded, errors.Join(owssh.ErrNotRecorded, context.Canceled), nil)
		scan := func(ctx context.Context, o *ReadOperation) (*Result, FailureReason, error) {
			err := runOwnedRead(ctx, o, f.coordinator.state.deps, ScanRead, func(context.Context, *readFactory) error { return cause })
			return nil, classifyScanError(err), err
		}
		result, err := NewExecutor(nil, nil).WithScanFunc(scan).RunRead(context.Background(), op)
		if result != nil || !errors.Is(err, owssh.ErrNotRecorded) || !errors.Is(err, context.Canceled) {
			t.Fatalf("executor lost recording or cancellation identity: %v", err)
		}
		d, finished := op.Finish()
		var failure *credprotect.AttemptFailure
		if !errors.As(finished, &failure) || failure.Reason != credprotect.FailureNotRecorded || !errors.Is(finished, context.Canceled) || d.Reason != "not_recorded" {
			t.Fatalf("owned finish lost recording failure: reason=%s error=%v", d.Reason, finished)
		}
	})
}
