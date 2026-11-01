package worker

import (
	"context"

	"github.com/Hanalyx/openwatch/internal/scanbackoff"
)

type BackoffDecision = scanbackoff.BackoffDecision

const (
	BackoffComplete    = scanbackoff.BackoffComplete
	BackoffHostFailure = scanbackoff.BackoffHostFailure
	BackoffRefused     = scanbackoff.BackoffRefused
	BackoffSuperseded  = scanbackoff.BackoffSuperseded
	BackoffCanceled    = scanbackoff.BackoffCanceled
)

type BackoffInput = scanbackoff.BackoffInput
type BackoffDBTX = scanbackoff.BackoffDBTX

// ApplyScanBackoffWith delegates to the writer shared by terminal publication.
func ApplyScanBackoffWith(ctx context.Context, db BackoffDBTX, in BackoffInput) error {
	return scanbackoff.ApplyScanBackoffWith(ctx, db, in)
}
