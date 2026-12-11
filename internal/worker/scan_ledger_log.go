package worker

import (
	"context"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/google/uuid"
)

// warnScanLedgerTruncated logs one WARN when a scan's command ledger stored
// only a prefix of its commands. Not implemented yet.
func warnScanLedgerTruncated(ctx context.Context, scanID, hostID uuid.UUID, d kensa.ReadDiagnostics) {
}
