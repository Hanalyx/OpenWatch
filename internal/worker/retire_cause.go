package worker

import (
	"context"
	"time"

	"github.com/Hanalyx/openwatch/internal/errcause"
)

// retireCauses is a stub until the retirement warning is routed.
var retireCauses = errcause.NewLimiter(time.Minute)

func warnRetireIncomplete(context.Context, error) {}
