package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/Hanalyx/openwatch/internal/errcause"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
)

// reconcileCauses admits each distinct cause of a failed reconcile pass once
// a minute. The worker loops retry every 200 ms; without it a lasting cause,
// such as a schema that was never migrated, fills the log with identical
// lines.
var reconcileCauses = errcause.NewLimiter(time.Minute)

// reconcileSentinels are protectedmutation errors whose text is fixed and
// safe to log as part of a cause.
var reconcileSentinels = []error{
	protectedmutation.ErrInvalid, protectedmutation.ErrTerminalConflict, protectedmutation.ErrHostHeld,
	protectedmutation.ErrGuardLost, protectedmutation.ErrRecordingUnknown, protectedmutation.ErrEntryCommitUnknown,
	protectedmutation.ErrResultBinding, protectedmutation.ErrOutcomeSealed,
}

// warnReconcileIncomplete logs why a pass over abandoned mutation recording
// did not finish: the redacted cause (errcause.Of), never the connection
// string or the error's free text, at most once a minute per cause, with the
// number of repeats not logged since the last line.
func warnReconcileIncomplete(ctx context.Context, err error) {
	cause := errcause.Of(err, reconcileSentinels...)
	ok, suppressed := reconcileCauses.Allow(cause)
	if !ok {
		return
	}
	slog.WarnContext(ctx, "abandoned mutation recording incomplete", "cause", cause, "repeats_suppressed", suppressed)
}
