package worker

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/scanterminal"
	"github.com/google/uuid"
)

func scanRefusalLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		if e := json.Unmarshal([]byte(line), &rec); e != nil {
			t.Fatal(e, line)
		}
		if rec["msg"] == "protected scan refused" {
			out = append(out, rec)
		}
	}
	return out
}

// @spec system-worker-subcommand
// @ac AC-26
// A refused protected scan writes one WARN naming the scan, the host, the
// class of what was refused and the stable refusal code it recorded; the
// replay of its retained claim writes none.
func TestProtectedScanRefusalIsLogged(t *testing.T) {
	t.Run("system-worker-subcommand/AC-26", func(t *testing.T) {
		f := protectedScan(t)
		j, ctx := f.claim(t)
		s, err := NewReadSupervisor(context.Background(), time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer s.Join()
		var buf bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn})))
		defer slog.SetDefault(previous)
		scope, err := s.Claim(ctx, j, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		f.worker.ProcessScan(scope, j)
		var recorded string
		if err = f.pool.QueryRow(ctx, "SELECT COALESCE(failure_reason,'') FROM scan_runs WHERE id=$1", j.ID).Scan(&recorded); err != nil {
			t.Fatal(err)
		}
		lines := scanRefusalLines(t, &buf)
		if len(lines) != 1 {
			t.Fatalf("%d refusal warnings, want 1; log:\n%s", len(lines), buf.String())
		}
		rec := lines[0]
		class := scanRefusalClass(recorded, kensa.ReadDiagnostics{})
		if recorded == "" || class == "other refusal" || rec["level"] != "WARN" || rec["scan_id"] != j.ID.String() || rec["host_id"] != f.host.String() || rec["reason"] != recorded || rec["class"] != class {
			t.Fatalf("warning %v; want scan %s, host %s, reason %q (recorded), class %q", rec, j.ID, f.host, recorded, class)
		}
		buf.Reset()
		scope, err = s.Claim(ctx, j, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		f.worker.ProcessScan(scope, j)
		if got := scanRefusalLines(t, &buf); len(got) != 0 {
			t.Fatalf("the replay wrote %d refusal warnings, want 0", len(got))
		}
	})
}

// @spec system-worker-subcommand
// @ac AC-26
// The refusal class is a fixed text chosen from the recorded code and the
// diagnostics' counts. A command outside the reviewed catalog is named as
// that class with the refused count, never with its bytes or its hash.
func TestScanRefusalClass(t *testing.T) {
	t.Run("system-worker-subcommand/AC-26", func(t *testing.T) {
		for _, c := range []struct {
			reason      string
			unsupported int64
			class       string
		}{
			{"policy_refused", 1, "command outside the reviewed catalog"},
			{"policy_refused", 0, "read policy"},
			{"host_key_refused", 0, "connection policy"},
			{"protection_unavailable", 0, "credential protection"},
			{"no_profile", 0, "credential protection"},
			{"evidence_limit", 0, "other refusal"},
		} {
			if class := scanRefusalClass(c.reason, kensa.ReadDiagnostics{Unsupported: c.unsupported}); class != c.class {
				t.Errorf("%q with %d unsupported: %q, want %q", c.reason, c.unsupported, class, c.class)
			}
		}
		// A receipt that is not a refusal writes nothing.
		var buf bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
		defer slog.SetDefault(previous)
		warnScanRefused(context.Background(), uuid.New(), uuid.New(), "", scanterminal.Receipt{}, kensa.ReadDiagnostics{Unsupported: 1})
		if buf.Len() != 0 {
			t.Fatalf("a receipt with no refused decision logged: %s", buf.String())
		}
	})
}
