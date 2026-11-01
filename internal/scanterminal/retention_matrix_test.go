package scanterminal

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/Hanalyx/openwatch/internal/retention"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func scanMigrationProvider(t *testing.T, p *pgxpool.Pool) *goose.Provider {
	t.Helper()
	db := stdlib.OpenDBFromPool(p)
	t.Cleanup(func() { _ = db.Close() })
	provider, e := goose.NewProvider(goose.DialectPostgres, db, migrations.FS())
	if e != nil {
		t.Fatal(e)
	}
	return provider
}

// @spec system-scan-runs
// @ac AC-12
func TestProtectedScanPopulatedLegacyMigration(t *testing.T) {
	t.Run("system-scan-runs/AC-12", func(t *testing.T) {
		p := dbtest.FreshPool(t)
		ctx := context.Background()
		provider := scanMigrationProvider(t, p)
		if _, e := provider.DownTo(ctx, 75); e != nil {
			t.Fatal(e)
		}
		owner, host := uuid.New(), uuid.New()
		if _, e := p.Exec(ctx, "INSERT INTO users(id,username,email,password_hash) VALUES($1,'legacy-scan','legacy@example.test','fixture')", owner); e != nil {
			t.Fatal(e)
		}
		if _, e := p.Exec(ctx, "INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'legacy-scan','192.0.2.4',$2)", host, owner); e != nil {
			t.Fatal(e)
		}
		ids := []uuid.UUID{uuid.New(), uuid.New(), uuid.New()}
		at := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
		for i, id := range ids {
			var finished any = at
			if i == 2 {
				finished = nil
			}
			if _, e := p.Exec(ctx, `INSERT INTO scan_runs(id,host_id,status,trigger_source,queued_at,finished_at,rules_pass,rules_fail,rules_skipped,rules_error) VALUES($1,$2,'completed','scheduled',$3,$4,1,0,0,0)`, id, host, at.Add(time.Duration(i)*time.Hour), finished); e != nil {
				t.Fatal(e)
			}
		}
		var winner uuid.UUID
		if e := p.QueryRow(ctx, "SELECT id FROM scan_runs WHERE host_id=$1 ORDER BY finished_at DESC NULLS LAST,id DESC LIMIT 1", host).Scan(&winner); e != nil {
			t.Fatal(e)
		}
		var before []byte
		if e := p.QueryRow(ctx, "SELECT jsonb_agg(to_jsonb(r) ORDER BY id) FROM scan_runs r WHERE host_id=$1", host).Scan(&before); e != nil {
			t.Fatal(e)
		}
		if _, e := provider.UpTo(ctx, 76); e != nil {
			t.Fatal(e)
		}
		var selected uuid.UUID
		var state string
		if e := p.QueryRow(ctx, "SELECT scan_id,selection_state FROM corpus_current_scan($1)", host).Scan(&selected, &state); e != nil {
			t.Fatal(e)
		}
		if selected != winner || state != "legacy" {
			t.Fatalf("anchor=%s state=%s want=%s", selected, state, winner)
		}
		var after []byte
		if e := p.QueryRow(ctx, "SELECT jsonb_agg(to_jsonb(r)-'protected_read' ORDER BY id) FROM scan_runs r WHERE host_id=$1", host).Scan(&after); e != nil {
			t.Fatal(e)
		}
		var a, b any
		if e := json.Unmarshal(before, &a); e != nil {
			t.Fatal(e)
		}
		if e := json.Unmarshal(after, &b); e != nil {
			t.Fatal(e)
		}
		if !reflect.DeepEqual(a, b) {
			t.Fatal("migration changed historical values")
		}
		var known int
		if e := p.QueryRow(ctx, "SELECT count(*) FROM scan_runs WHERE protected_read IS NOT NULL").Scan(&known); e != nil || known != 0 {
			t.Fatalf("legacy absence fabricated: %d %v", known, e)
		}
		if _, e := provider.DownTo(ctx, 75); e == nil {
			t.Fatal("populated downgrade discarded frozen legacy anchor")
		}
		if v, e := provider.GetDBVersion(ctx); e != nil || v != 76 {
			t.Fatalf("failed downgrade changed schema version: %d %v", v, e)
		}
		if e := p.QueryRow(ctx, "SELECT scan_id FROM corpus_current_scan($1)", host).Scan(&selected); e != nil || selected != winner {
			t.Fatal("refused downgrade changed anchor", e)
		}
	})
}

// @spec system-retention-sweeper
// @ac AC-19
func TestProtectedScanPopulatedRetentionAndSchema(t *testing.T) {
	t.Run("system-retention-sweeper/AC-19", func(t *testing.T) {
		s, p, j, ctx := fixture(t)
		c, f := completedFixture(t, s, j, ctx)
		if _, e := s.Finalize(ctx, c, f); e != nil {
			t.Fatal(e)
		}
		snapshot := func() []byte {
			t.Helper()
			var raw []byte
			// Table names are fixed test inventory, not caller input.
			if e := p.QueryRow(ctx, `SELECT jsonb_build_object('runs',(SELECT jsonb_agg(to_jsonb(x)) FROM scan_runs x),'results',(SELECT jsonb_agg(to_jsonb(x)) FROM scan_results x),'evidence',(SELECT jsonb_agg(to_jsonb(x)) FROM scan_evidence x),'queue',(SELECT jsonb_agg(to_jsonb(x)) FROM job_queue x),'claims',(SELECT jsonb_agg(to_jsonb(x)) FROM scan_read_claims x),'receipts',(SELECT jsonb_agg(to_jsonb(x)) FROM scan_terminal_receipts x),'heads',(SELECT jsonb_agg(to_jsonb(x)) FROM scan_read_heads x),'origins',(SELECT jsonb_agg(to_jsonb(x)) FROM host_observation_heads x))`).Scan(&raw); e != nil {
				t.Fatal(e)
			}
			return raw
		}
		before := string(snapshot())
		if _, e := p.Exec(ctx, `INSERT INTO idempotency_keys(key,request_hash,response_status,response_body,actor_id,expires_at) VALUES('scan-retention-control','fixture',200,'{}','fixture',clock_timestamp()-interval '10 years')`); e != nil {
			t.Fatal(e)
		}
		if e := retention.NewSweeper(p, nil).Sweep(ctx); e != nil {
			t.Fatal(e)
		}
		var controls int
		if e := p.QueryRow(ctx, "SELECT count(*) FROM idempotency_keys WHERE key='scan-retention-control'").Scan(&controls); e != nil || controls != 0 {
			t.Fatalf("sweep did not execute positive deletion control: %d %v", controls, e)
		}
		if string(snapshot()) != before {
			t.Fatal("normal sweep changed retained scan or protection state")
		}
		for _, sql := range []string{
			"DELETE FROM scan_read_heads", "TRUNCATE scan_read_heads CASCADE", "DELETE FROM scan_read_claims", "TRUNCATE scan_read_claims CASCADE", "DELETE FROM scan_terminal_receipts", "TRUNCATE scan_terminal_receipts CASCADE",
			"UPDATE scan_read_heads SET issued_seq=issued_seq+1", "UPDATE scan_read_heads SET terminal_seq=0,last_terminal_scan_id=NULL", "UPDATE scan_read_heads SET published_seq=0,last_published_scan_id=NULL",
			"UPDATE scan_read_claims SET lease_token=gen_random_uuid()", "UPDATE scan_terminal_receipts SET effects='{}'", "UPDATE scan_terminal_receipts SET request_bytes=decode('00','hex')", "UPDATE scan_runs SET protected_read=NULL", "DELETE FROM scan_runs", "DELETE FROM scan_evidence",
		} {
			if _, e := p.Exec(ctx, sql); e == nil {
				t.Errorf("raw SQL discarded retained state: %s", sql)
			}
			if string(snapshot()) != before {
				t.Fatalf("refused SQL changed retained snapshot: %s", sql)
			}
		}
		provider := scanMigrationProvider(t, p)
		if _, e := provider.DownTo(ctx, 75); e == nil {
			t.Fatal("populated protected downgrade accepted")
		}
		if string(snapshot()) != before {
			t.Fatal("failed downgrade changed retained rows")
		}
	})
}
