package worker

import (
	"context"
	"log/slog"
	"time"

	"github.com/Hanalyx/openwatch/internal/errcause"
	"github.com/Hanalyx/openwatch/internal/scanterminal"
)

// retireCauses admits each distinct cause of a failed pass retiring abandoned
// scans once a minute. It is separate from reconcileCauses, so one failing
// pass does not hide the other's first line.
var retireCauses = errcause.NewLimiter(time.Minute)

// retireSentinels are scanterminal errors whose text is fixed and safe to log
// as part of a cause.
var retireSentinels = []error{
	scanterminal.ErrInvalid, scanterminal.ErrGuardLost, scanterminal.ErrTerminalConflict,
	scanterminal.ErrParentMissing, scanterminal.ErrRecordingUnknown,
}

// warnRetireIncomplete logs why a pass retiring abandoned scans did not
// finish: the redacted cause (errcause.Of), never the connection string or
// the error's free text, at most once a minute per cause, with the number of
// repeats not logged since the last line.
func warnRetireIncomplete(ctx context.Context, err error) {
	cause := errcause.Of(err, retireSentinels...)
	ok, suppressed := retireCauses.Allow(cause)
	if !ok {
		return
	}
	slog.WarnContext(ctx, "abandoned scan retirement incomplete", "cause", cause, "repeats_suppressed", suppressed)
}
