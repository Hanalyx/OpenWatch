//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/retention"
	"github.com/jackc/pgx/v5"
)

// @spec system-retention-sweeper
// @ac AC-21
func TestMutationPopulatedRetainedGraph(t *testing.T) {
	t.Run("system-retention-sweeper/AC-21", func(t *testing.T) {
		f, _, _, claim, frozen := mutationTerminalFixture(t, true)
		if _, e := f.store.Finalize(f.ctx, claim, frozen); e != nil {
			t.Fatal(e)
		}
		tables := []string{"mutation_host_heads", "mutation_actions", "mutation_claims", "mutation_entries", "mutation_receipts", "mutation_submission_links", "remediation_requests", "remediation_transactions", "job_queue", "credprotect_submissions", "credprotect_owner_registrations", "host_observation_heads"}
		snapshot := func() map[string]string {
			t.Helper()
			m := map[string]string{}
			for _, name := range tables {
				var value string
				if e := f.pool.QueryRow(f.ctx, fmt.Sprintf("SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]')::text FROM %s r", pgx.Identifier{name}.Sanitize())).Scan(&value); e != nil {
					t.Fatal(e)
				}
				m[name] = value
			}
			return m
		}
		before := snapshot()
		for _, name := range tables[:6] {
			if before[name] == "[]" {
				t.Fatal("retention graph is unpopulated", name)
			}
		}
		// A no-op sweeper cannot satisfy this positive old/fresh control.
		for _, old := range []bool{false, true} {
			label := "fresh"
			end := time.Now().Add(48 * time.Hour)
			if old {
				label = "expired"
				end = time.Now().Add(-48 * time.Hour)
			}
			if _, e := f.pool.Exec(f.ctx, "INSERT INTO idempotency_keys(actor_id,key,request_hash,response_status,response_body,expires_at) VALUES('mutation-fixture',$1,'fixture',200,'{}',$2)", label, end); e != nil {
				t.Fatal(e)
			}
		}
		for range 2 {
			if e := retention.NewSweeper(f.pool, nil).Sweep(f.ctx); e != nil {
				t.Fatal(e)
			}
		}
		var expired, fresh int
		if e := f.pool.QueryRow(f.ctx, "SELECT count(*) FILTER(WHERE key='expired'),count(*) FILTER(WHERE key='fresh') FROM idempotency_keys WHERE actor_id='mutation-fixture'").Scan(&expired, &fresh); e != nil || expired != 0 || fresh != 1 {
			t.Fatal("sweeper control", expired, fresh, e)
		}
		after := snapshot()
		for name, want := range before {
			if after[name] != want {
				t.Error("sweep changed retained graph", name)
			}
		}
		for _, name := range append(tables[:6:6], "remediation_transactions") {
			for _, sql := range []string{"DELETE FROM %s", "TRUNCATE %s CASCADE"} {
				if _, e := f.pool.Exec(f.ctx, fmt.Sprintf(sql, pgx.Identifier{name}.Sanitize())); e == nil {
					t.Fatal("retained graph removed", name, sql)
				}
			}
		}
		for _, statement := range []string{"DELETE FROM remediation_requests WHERE id=$1", "DELETE FROM job_queue WHERE id=$2", "DELETE FROM hosts WHERE id=$3", "DELETE FROM credprotect_submissions WHERE id IN (SELECT submission_id FROM mutation_submission_links)"} {
			// Fixed statements use only the arguments they reference.
			args := []any{}
			switch {
			case strings.Contains(statement, "$1"):
				args = []any{f.request}
			case strings.Contains(statement, "$2"):
				statement = strings.ReplaceAll(statement, "$2", "$1")
				args = []any{claim.Lease().JobID}
			case strings.Contains(statement, "$3"):
				statement = strings.ReplaceAll(statement, "$3", "$1")
				args = []any{f.host}
			}
			if _, e := f.pool.Exec(f.ctx, statement, args...); e == nil {
				t.Fatal("retained parent delete committed", statement)
			}
		}
		raw, e := os.ReadFile("../db/migrations/0077_mutation_ownership.sql")
		if e != nil {
			t.Fatal(e)
		}
		_, down, ok := strings.Cut(string(raw), "-- +goose Down")
		if !ok {
			t.Fatal("missing down")
		}
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = tx.Exec(f.ctx, down); e == nil {
			t.Error("populated downgrade discarded evidence")
		}
		_ = tx.Rollback(f.ctx)
		for name, want := range before {
			if snapshot()[name] != want {
				t.Error("rejected delete/down changed graph", name)
			}
		}
	})
}
