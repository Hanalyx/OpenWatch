package scanresult

import (
	"bytes"
	"context"
	"crypto/sha256"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
)

// @spec system-scan-results-store
// @ac AC-09
func TestScanHistorySuppliedTransaction(t *testing.T) {
	t.Run("system-scan-results-store/AC-09", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		host := seedHost(t, pool, seedUser(t, pool))
		run := seedScanRun(t, pool, host)
		ctx := context.Background()
		at := time.Now().UTC()
		raw := []byte(`{ "b": 2, "a": 1 }`)
		batch := PersistBatch{ScanID: run, HostID: host, Results: []Result{passResult("r1", raw)}}
		writer := NewWriter(nil) // Any use of a pool is a defect.
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = writer.PersistWith(ctx, tx, batch, at); err != nil {
			t.Fatal(err)
		}
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		if n := countRows(t, pool, "SELECT count(*) FROM scan_results"); n != 0 {
			t.Fatalf("rollback retained %d results", n)
		}
		if n := countRows(t, pool, "SELECT count(*) FROM scan_evidence"); n != 0 {
			t.Fatalf("rollback retained %d evidence blobs", n)
		}
		tx, err = pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if err = writer.PersistWith(ctx, tx, batch, at); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		var hash []byte
		if err = pool.QueryRow(ctx, "SELECT evidence_hash FROM scan_results WHERE scan_id=$1", run).Scan(&hash); err != nil {
			t.Fatal(err)
		}
		want := sha256.Sum256(raw)
		if !bytes.Equal(hash, want[:]) {
			t.Fatal("evidence hashed after normalization")
		}
		tx, err = pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		batch.Results[0].Status = StatusFail
		if err = writer.PersistWith(ctx, tx, batch, at); err == nil {
			t.Fatal("conflicting repeat hid behind ON CONFLICT")
		}
	})
}
