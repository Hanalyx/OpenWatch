package worker

import (
	"context"
	"log/slog"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/google/uuid"
)

// warnScanLedgerTruncated logs one WARN when a scan's command ledger stored
// only a prefix of its commands: the scan and host IDs and the counts. The
// scan still completes; the full head commits to every command.
func warnScanLedgerTruncated(ctx context.Context, scanID, hostID uuid.UUID, d kensa.ReadDiagnostics) {
	if d.TruncatedAt == 0 {
		return
	}
	slog.WarnContext(ctx, "scan command ledger truncated", "scan_id", scanID, "host_id", hostID, "total_commands", d.TotalCommands, "truncated_at", d.TruncatedAt, "full_entries_dropped", d.LedgerDropped)
}
