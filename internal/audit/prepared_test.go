package audit

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
)

// @spec system-audit-emission
// @ac AC-26
func TestScanAuditAtomicTerminal(t *testing.T) {
	t.Run("system-audit-emission/AC-26", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		ctx := correlation.Set(context.Background(), "prepared-audit")
		raw := MakeDetail(map[string]any{"password": "test-only-value", "reason": strings.Repeat("a", 300) + "\n"})
		ev, err := Prepare(ctx, ScanFailed, Event{ID: uuid.New(), OccurredAt: time.Now(), ActorType: "system", Detail: raw})
		if err != nil {
			t.Fatal(err)
		}
		for i := range raw {
			raw[i] = 'x'
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = InsertPreparedWith(ctx, tx, []PreparedEvent{ev}); err != nil {
			t.Fatal(err)
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var count int
		if err = pool.QueryRow(ctx, "SELECT count(*) FROM audit_events WHERE correlation_id=$1", "prepared-audit").Scan(&count); err != nil || count != 0 {
			t.Fatalf("rollback audit: %d %v", count, err)
		}
		tx, err = pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = InsertPreparedWith(ctx, tx, []PreparedEvent{ev}); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		var secret, reason string
		if err = pool.QueryRow(ctx, "SELECT detail->>'password', detail->>'reason' FROM audit_events WHERE correlation_id=$1", "prepared-audit").Scan(&secret, &reason); err != nil {
			t.Fatal(err)
		}
		if secret != RedactedPlaceholder || len(reason) != MaxDetailFieldLen {
			t.Fatalf("redaction/clipping: %q length %d", secret, len(reason))
		}
		if err = InsertPreparedWith(ctx, pool, []PreparedEvent{ev}); err == nil {
			t.Fatal("duplicate event bypassed receipt ownership")
		}
		if err = InsertPreparedWith(ctx, pool, []PreparedEvent{{}}); err == nil {
			t.Fatal("zero prepared capability accepted")
		}
		if _, err = Prepare(context.Background(), ScanFailed, Event{ActorType: "system"}); err == nil {
			t.Fatal("missing correlation accepted")
		}
		if _, err = Prepare(ctx, ScanFailed, Event{ActorType: "system", Detail: []byte(`{`)}); err == nil {
			t.Fatal("malformed detail accepted")
		}
	})
}
