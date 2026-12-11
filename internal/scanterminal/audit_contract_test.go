package scanterminal

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/Hanalyx/openwatch/internal/audit"
)

// @spec system-kensa-executor
// @ac AC-05
func TestProtectedTerminalAuditLifecycle(t *testing.T) {
	t.Run("system-kensa-executor/AC-05", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, f := completedFixture(t, s, j, ctx)
		if _, e := s.Finalize(ctx, c, f); e != nil {
			t.Fatal(e)
		}
		if _, e := s.Finalize(ctx, c, f); e != nil {
			t.Fatal(e)
		}
		rows, e := p.Query(ctx, "SELECT action,detail FROM audit_events WHERE action IN ('scan.started','scan.completed','scan.failed') ORDER BY occurred_at,id")
		if e != nil {
			t.Fatal(e)
		}
		defer rows.Close()
		counts := map[string]int{}
		for rows.Next() {
			var code string
			var raw []byte
			if e = rows.Scan(&code, &raw); e != nil {
				t.Fatal(e)
			}
			counts[code]++
			var detail map[string]any
			if e = json.Unmarshal(raw, &detail); e != nil {
				t.Fatal(e)
			}
			for key := range detail {
				if !slices.Contains(audit.Metadata[audit.Code(code)].DetailKeys, key) {
					t.Errorf("terminal audit %s emits undeclared key %s", code, key)
				}
			}
		}
		if e = rows.Err(); e != nil {
			t.Fatal(e)
		}
		if counts["scan.started"] != 1 || counts["scan.completed"] != 1 || counts["scan.failed"] != 0 {
			t.Fatalf("terminal lifecycle duplicated or absent: %v", counts)
		}
	})
}
