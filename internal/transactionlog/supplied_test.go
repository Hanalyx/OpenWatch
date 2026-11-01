package transactionlog

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
)

// @spec system-transaction-log-writer
// @ac AC-17
func TestObservedScanTransaction(t *testing.T) {
	t.Run("system-transaction-log-writer/AC-17", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		host := seedHost(t, pool, seedUser(t, pool))
		ctx := correlation.Set(context.Background(), "supplied-writer")
		at := time.Now().UTC()
		batch := ApplyBatch{ScanID: uuid.New(), HostID: host, Origin: OriginScan, Results: []Result{{RuleID: "r1", Status: StatusPass, Evidence: []byte(`{}`)}}}
		writer := NewWriter(nil, nil)
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		effects, err := writer.ApplyWith(ctx, tx, batch, at)
		if err != nil {
			t.Fatal(err)
		}
		if len(effects.Audit) != 1 {
			t.Fatalf("finding effects: %d", len(effects.Audit))
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		var n int
		if err = pool.QueryRow(ctx, "SELECT count(*) FROM host_rule_state").Scan(&n); err != nil || n != 0 {
			t.Fatalf("rollback state %d %v", n, err)
		}
		tx, err = pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = writer.ApplyWith(ctx, tx, batch, at); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		batch.ScanID = uuid.New()
		tx, err = pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		effects, err = writer.ApplyWith(ctx, tx, batch, at)
		if err != nil {
			t.Fatal(err)
		}
		if len(effects.Audit) != 0 {
			t.Fatalf("unchanged scan created %d findings", len(effects.Audit))
		}
		if err = tx.QueryRow(ctx, "SELECT check_count FROM host_rule_state WHERE host_id=$1", host).Scan(&n); err != nil || n != 2 {
			t.Fatalf("unchanged scan not applied: %d %v", n, err)
		}
	})
}
