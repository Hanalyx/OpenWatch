package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/google/uuid"
)

// @spec system-kensa-executor
// @ac AC-44
// A scan whose command ledger was truncated logs one WARN with the scan ID and
// the counts; an untruncated scan logs none.
func TestScanLedgerTruncationIsLogged(t *testing.T) {
	t.Run("system-kensa-executor/AC-44", func(t *testing.T) {
		var buf bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		defer slog.SetDefault(previous)
		scan, host := uuid.New(), uuid.New()
		warnScanLedgerTruncated(context.Background(), scan, host, kensa.ReadDiagnostics{TotalCommands: 7999})
		warnScanLedgerTruncated(context.Background(), scan, host, kensa.ReadDiagnostics{TotalCommands: 9100, TruncatedAt: 8000})
		var lines []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			var rec map[string]any
			if e := json.Unmarshal([]byte(line), &rec); e != nil {
				t.Fatal(e, line)
			}
			lines = append(lines, rec)
		}
		if len(lines) != 1 {
			t.Fatalf("want one WARN, got %d: %v", len(lines), lines)
		}
		w := lines[0]
		if w["msg"] != "scan command ledger truncated" || w["scan_id"] != scan.String() || w["host_id"] != host.String() || w["total_commands"] != float64(9100) || w["truncated_at"] != float64(8000) {
			t.Fatal("WARN fields", w)
		}
	})
}
