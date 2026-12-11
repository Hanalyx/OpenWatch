package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/errcause"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/jackc/pgx/v5/pgxpool"
)

// fixtureCauseDSN names a closed local port; pgx's error for it names the
// host, user and database it tried.
const fixtureCauseDSN = "postgres://fixture_reconcile_user:fixture-reconcile-password@127.0.0.1:1/fixture_reconcile_db?sslmode=disable&connect_timeout=2" // pragma: allowlist secret

// captureWarnings routes slog's default logger to a buffer for the test.
func captureWarnings(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return &buf
}

func reconcileLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	for _, leak := range []string{"fixture-reconcile-password", "fixture_reconcile_user", "fixture_reconcile_db", "127.0.0.1", "postgres://"} { // pragma: allowlist secret
		if strings.Contains(buf.String(), leak) {
			t.Fatalf("log carries %q: %s", leak, buf.String())
		}
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if e := json.Unmarshal([]byte(line), &rec); e != nil {
			t.Fatal(e, line)
		}
		if rec["msg"] == "abandoned mutation recording incomplete" {
			out = append(out, rec)
		}
	}
	buf.Reset()
	return out
}

// @spec system-credential-protection
// @ac AC-116
// A failed pass over abandoned mutation recording names its cause: a
// database error's SQLSTATE and message, a fixed text for a failed
// connection, never the connection string. A lasting cause is logged once a
// minute with the count of repeats not logged.
func TestReconcileWarningNamesRedactedCause(t *testing.T) {
	t.Run("system-credential-protection/AC-116", func(t *testing.T) {
		now := time.Unix(2_000_000, 0)
		saved := reconcileCauses
		reconcileCauses = errcause.NewLimiterAt(time.Minute, func() time.Time { return now })
		t.Cleanup(func() { reconcileCauses = saved })
		buf := captureWarnings(t)
		ctx := context.Background()

		// A real server error: the relation a schema that was never migrated lacks.
		pool := dbtest.Pool(t)
		_, pgErr := pool.Exec(ctx, "SELECT 1 FROM ow_reconcile_cause_missing_relation")
		if pgErr == nil {
			t.Fatal("query of a missing relation succeeded")
		}
		// A real connection failure through a DSN carrying a password.
		bad, e := pxpool(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer bad.Close()
		_, connErr := bad.Exec(ctx, "SELECT 1")
		if connErr == nil {
			t.Fatal("query through a closed port succeeded")
		}
		if !strings.Contains(connErr.Error(), "fixture_reconcile_user") {
			t.Fatalf("control: pgx's error no longer names its user (%q)", connErr.Error())
		}

		warnReconcileIncomplete(ctx, fmt.Errorf("reconcile: %w", pgErr))
		warnReconcileIncomplete(ctx, fmt.Errorf("reconcile: %w", connErr))
		warnReconcileIncomplete(ctx, fmt.Errorf("reconcile: %w", protectedmutation.ErrRecordingUnknown))
		lines := reconcileLines(t, buf)
		want := []string{
			`sqlstate 42P01: relation "ow_reconcile_cause_missing_relation" does not exist`,
			errcause.ConnectFailed,
			protectedmutation.ErrRecordingUnknown.Error(),
		}
		if len(lines) != len(want) {
			t.Fatalf("%d warnings, want %d: %v", len(lines), len(want), lines)
		}
		for i, rec := range lines {
			if rec["level"] != "WARN" || rec["cause"] != want[i] || rec["repeats_suppressed"] != float64(0) {
				t.Errorf("warning %d = %v, want WARN with cause %q", i, rec, want[i])
			}
		}

		// The same cause every 200 ms for a minute: one line, then one line
		// counting the repeats.
		for i := 0; i < 299; i++ {
			now = now.Add(200 * time.Millisecond)
			warnReconcileIncomplete(ctx, fmt.Errorf("reconcile: %w", pgErr))
		}
		if got := reconcileLines(t, buf); len(got) != 0 {
			t.Fatalf("%d warnings inside the minute, want 0", len(got))
		}
		now = now.Add(200 * time.Millisecond)
		warnReconcileIncomplete(ctx, fmt.Errorf("reconcile: %w", pgErr))
		got := reconcileLines(t, buf)
		if len(got) != 1 || got[0]["cause"] != want[0] || got[0]["repeats_suppressed"] != float64(299) {
			t.Fatalf("after the minute: %v, want one warning with repeats_suppressed 299", got)
		}
	})
}

func pxpool(ctx context.Context) (*pgxpool.Pool, error) {
	return pgxpool.New(ctx, fixtureCauseDSN)
}

// @spec system-credential-protection
// @ac AC-116
// Both worker loops report a failed reconcile pass through
// warnReconcileIncomplete, never with a bare line that drops the cause.
func TestReconcileSitesLogTheCause(t *testing.T) {
	t.Run("system-credential-protection/AC-116", func(t *testing.T) {
		for _, path := range []string{"worker.go", "scan_worker.go"} {
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			src := string(raw)
			at := strings.Index(src, "mutationStore.ReconcileUnknown(")
			if at < 0 {
				t.Fatalf("%s: ReconcileUnknown call has moved; this check is stale", path)
			}
			block := src[at:]
			if end := strings.Index(block, "\n\t\t\t}\n"); end > 0 {
				block = block[:end]
			}
			if !strings.Contains(block, "warnReconcileIncomplete(") {
				t.Errorf("%s: a failed ReconcileUnknown is not reported through warnReconcileIncomplete:\n%s", path, block)
			}
			if strings.Contains(src, `"abandoned mutation recording incomplete")`) {
				t.Errorf("%s: logs the reconcile failure without its cause", path)
			}
		}
	})
}
