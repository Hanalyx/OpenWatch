package corpus

import (
	"context"
	"crypto/sha256"
	"reflect"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/google/uuid"
)

// @spec system-current-corpus
// @ac AC-25
func TestProtectedPublicationReaders(t *testing.T) {
	t.Run("system-current-corpus/AC-25", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		host := seedHost(t, pool, seedUser(t, pool))
		ctx := context.Background()
		now := time.Now().UTC()
		old := seedRun(t, pool, host, "completed", now.Add(-time.Hour), now)
		current := seedRun(t, pool, host, "completed", now.Add(-time.Minute), now.Add(-time.Second))
		seedRuleState(t, pool, host, "old-rule", "fail", old)
		seedRuleState(t, pool, host, "current-rule", "pass", current)
		var before uuid.UUID
		if err := pool.QueryRow(ctx, "SELECT scan_id FROM corpus_current_scan($1)", host).Scan(&before); err != nil {
			t.Fatal(err)
		}
		if before != old {
			t.Fatal("legacy order changed")
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err = tx.Exec(ctx, `INSERT INTO scan_read_heads(host_record_id,last_published_scan_id) SELECT $1,scan_id FROM corpus_current_scan($1)`, host); err != nil {
			t.Fatal(err)
		}
		claim := uuid.New()
		lease := uuid.New()
		request := []byte("OW-SCAN-TERMINAL/v1\x00fixture")
		sum := sha256.Sum256(request)
		if _, err = tx.Exec(ctx, `UPDATE scan_read_heads SET issued_seq=1 WHERE host_record_id=$1`, host); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO scan_read_claims(id,scan_id,lease_token,host_record_id,sequence) VALUES($1,$2,$3,$4,1)`, claim, current, lease, host); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `INSERT INTO scan_terminal_receipts(scan_id,lease_token,host_record_id,claim_id,sequence,request_bytes,request_sha256,decision,effects) VALUES($1,$2,$3,$4,1,$5,$6,'completed','{}')`, current, lease, host, claim, request, sum[:]); err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, `UPDATE scan_read_heads SET terminal_seq=1,published_seq=1,last_terminal_scan_id=$2,last_published_scan_id=$2 WHERE host_record_id=$1`, host, current); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if got := inCorpus(t, pool, host); !reflect.DeepEqual(got, []string{"current-rule"}) {
			t.Fatalf("pointer corpus %v", got)
		}
		label, err := scanruns.LatestCompletedForHost(ctx, pool, host)
		if err != nil {
			t.Fatal(err)
		}
		if label.ID != current {
			t.Fatalf("label %s disagrees with publication %s", label.ID, current)
		}
		for _, stmt := range []string{`UPDATE scan_read_heads SET last_published_scan_id=NULL,published_seq=0 WHERE host_record_id=$1`, `DELETE FROM scan_read_heads WHERE host_record_id=$1`, `DELETE FROM scan_terminal_receipts WHERE host_record_id=$1`, `DELETE FROM scan_read_claims WHERE host_record_id=$1`} {
			if _, err = pool.Exec(ctx, stmt, host); err == nil {
				t.Fatalf("retained state changed: %s", stmt)
			}
		}
		if _, err = pool.Exec(ctx, `DELETE FROM scan_runs WHERE id=$1`, current); err == nil {
			t.Fatal("published run deleted")
		}
		later := seedRun(t, pool, host, "completed", now, now.Add(time.Hour))
		_ = later
		label, err = scanruns.LatestCompletedForHost(ctx, pool, host)
		if err != nil || label.ID != current {
			t.Fatalf("late legacy row replaced protected selection: %v %v", label, err)
		}
	})
}
