package posture

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
)

// @spec system-posture-snapshots
// @ac AC-13
func TestPublicationSelection(t *testing.T) {
	t.Run("system-posture-snapshots/AC-13", func(t *testing.T) {
		ctx := context.Background()
		pool := dbtest.FreshPool(t)
		owner := uuid.New()
		host := uuid.New()
		selected := uuid.New()
		later := uuid.New()
		at := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
		if _, err := pool.Exec(ctx, "INSERT INTO users(id,username,email,password_hash) VALUES($1,'reader','reader@example.test','test-only')", owner); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'reader','192.0.2.7',$2)", host, owner); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO scan_runs(id,host_id,trigger_source,status,finished_at,rules_pass,rules_fail,rules_skipped,rules_error,engine_version)
   VALUES($1,$2,'scheduled','completed',$3,0,0,0,0,'selected-engine')`, selected, host, at); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO scan_read_heads(host_record_id,last_published_scan_id) VALUES($1,$2)`, host, selected); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO scan_runs(id,host_id,trigger_source,status,finished_at,rules_pass,rules_fail,rules_skipped,rules_error,engine_version)
   VALUES($1,$2,'scheduled','completed',$3,1,0,0,0,'unpublished-engine')`, later, host, at.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}

		if _, err := Rollup(ctx, pool, at); err != nil {
			t.Fatal(err)
		}
		var engine string
		var total int
		var score *float64
		if err := pool.QueryRow(ctx, "SELECT engine_version,total,score_pct FROM posture_snapshots WHERE host_id=$1 AND framework=''", host).Scan(&engine, &total, &score); err != nil {
			t.Fatal("selected zero-result run must produce snapshot:", err)
		}
		if engine != "selected-engine" || total != 0 || score != nil {
			t.Fatalf("snapshot %s %d %v", engine, total, score)
		}

	})
}
