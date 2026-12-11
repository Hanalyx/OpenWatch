package worker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/errcause"
	"github.com/Hanalyx/openwatch/internal/scanterminal"
)

func retireLines(t *testing.T, raw string) []map[string]any {
	t.Helper()
	for _, leak := range []string{"fixture-reconcile-password", "fixture_reconcile_user", "fixture_reconcile_db", "127.0.0.1", "postgres://", "192.0.2.7", "token=abc"} { // pragma: allowlist secret
		if strings.Contains(raw, leak) {
			t.Fatalf("log carries %q: %s", leak, raw)
		}
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if e := json.Unmarshal([]byte(line), &rec); e != nil {
			t.Fatal(e, line)
		}
		if rec["msg"] == "abandoned scan retirement incomplete" {
			out = append(out, rec)
		}
	}
	return out
}

// @spec system-credential-protection
// @ac AC-119
// A failed pass retiring abandoned scans names its redacted cause, with
// scanterminal's sentinels as fixed text, never the DSN or an unknown error's
// text. A lasting cause is logged once a minute with the count of repeats
// not logged, on a limiter of its own.
func TestRetireWarningNamesRedactedCause(t *testing.T) {
	t.Run("system-credential-protection/AC-119", func(t *testing.T) {
		now := time.Unix(2_000_000, 0)
		saved := retireCauses
		retireCauses = errcause.NewLimiterAt(time.Minute, func() time.Time { return now })
		t.Cleanup(func() { retireCauses = saved })
		buf := captureWarnings(t)
		ctx := context.Background()

		pool := dbtest.Pool(t)
		_, pgErr := pool.Exec(ctx, "SELECT 1 FROM ow_retire_cause_missing_relation")
		if pgErr == nil {
			t.Fatal("query of a missing relation succeeded")
		}
		bad, e := pxpool(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer bad.Close()
		_, connErr := bad.Exec(ctx, "SELECT 1")
		if connErr == nil || !strings.Contains(connErr.Error(), "fixture_reconcile_user") {
			t.Fatalf("control: pgx's connection error no longer names its user (%v)", connErr)
		}

		errs := []error{pgErr, connErr}
		want := []string{`sqlstate 42P01: relation "ow_retire_cause_missing_relation" does not exist`, errcause.ConnectFailed}
		for _, sentinel := range []error{scanterminal.ErrInvalid, scanterminal.ErrGuardLost, scanterminal.ErrTerminalConflict, scanterminal.ErrParentMissing, scanterminal.ErrRecordingUnknown} {
			errs = append(errs, sentinel)
			want = append(want, sentinel.Error())
		}
		errs = append(errs, errors.New("retire 192.0.2.7 token=abc"))
		want = append(want, "*errors.errorString")
		for _, err := range errs {
			warnRetireIncomplete(ctx, fmt.Errorf("retire: %w", err))
		}
		lines := retireLines(t, buf.String())
		buf.Reset()
		if len(lines) != len(want) {
			t.Fatalf("%d warnings, want %d: %v", len(lines), len(want), lines)
		}
		for i, rec := range lines {
			if rec["level"] != "WARN" || rec["cause"] != want[i] || rec["repeats_suppressed"] != float64(0) || rec["error"] != nil {
				t.Errorf("warning %d = %v, want WARN with cause %q and no error field", i, rec, want[i])
			}
		}

		// A reconcile line with the same cause does not spend the retirement
		// line's allowance.
		warnReconcileIncomplete(ctx, fmt.Errorf("reconcile: %w", pgErr))
		buf.Reset()
		for i := 0; i < 299; i++ {
			now = now.Add(200 * time.Millisecond)
			warnRetireIncomplete(ctx, fmt.Errorf("retire: %w", pgErr))
		}
		if got := retireLines(t, buf.String()); len(got) != 0 {
			t.Fatalf("%d warnings inside the minute, want 0", len(got))
		}
		buf.Reset()
		now = now.Add(200 * time.Millisecond)
		warnRetireIncomplete(ctx, fmt.Errorf("retire: %w", pgErr))
		got := retireLines(t, buf.String())
		if len(got) != 1 || got[0]["cause"] != want[0] || got[0]["repeats_suppressed"] != float64(299) {
			t.Fatalf("after the minute: %v, want one warning with repeats_suppressed 299", got)
		}
	})
}

// @spec system-credential-protection
// @ac AC-119
// Both worker loops report a failed retirement pass through
// warnRetireIncomplete, never with the raw error.
func TestRetireSitesLogTheCause(t *testing.T) {
	t.Run("system-credential-protection/AC-119", func(t *testing.T) {
		for _, path := range []string{"worker.go", "scan_worker.go"} {
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			src := string(raw)
			at := strings.Index(src, "terminal.RetireOne(")
			if at < 0 {
				t.Fatalf("%s: RetireOne call has moved; this check is stale", path)
			}
			block := src[at:]
			if end := strings.Index(block, "\n\t\t\t}\n"); end > 0 {
				block = block[:end]
			}
			if !strings.Contains(block, "warnRetireIncomplete(") {
				t.Errorf("%s: a failed RetireOne is not reported through warnRetireIncomplete:\n%s", path, block)
			}
			if strings.Contains(src, `"abandoned scan retirement incomplete", "error"`) {
				t.Errorf("%s: logs the retirement failure with its raw error", path)
			}
		}
	})
}
