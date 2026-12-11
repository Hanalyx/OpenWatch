//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// @spec system-retention-sweeper
// @ac AC-20
func TestMutationPopulatedLegacyUpgrade(t *testing.T) {
	t.Run("system-retention-sweeper/AC-20", func(t *testing.T) {
		sf := newSudoFixture(t)
		f := sf.f
		ctx := correlation.Set(context.Background(), "mutation-upgrade-fixture")
		f.confirm(sf.host, sf.auth.Account().Username())
		bindClass(t, f, sf.auth.Account(), Target{Scope: ScopeLocal})
		sub := sf.reserve(t, sf.issue(t))
		f.clock.Advance(3 * time.Hour)
		if released, e := f.StoreBase().ReleaseIfUntransmittable(ctx, sub.ID); e != nil || !released.Released {
			t.Fatal(released, e)
		}
		for _, status := range []string{"approved", "executing", "executed"} {
			request := uuid.New()
			if _, e := f.pool.Exec(ctx, "INSERT INTO remediation_requests(id,host_id,rule_id,status,requested_by) VALUES($1,$2,$3,$4,$5)", request, sf.host, "legacy-"+status, status, f.user); e != nil {
				t.Fatal(e)
			}
			if _, e := f.pool.Exec(ctx, "INSERT INTO remediation_transactions(id,request_id,ordinal,rule_id,kensa_txn_id,phase_result,evidence) VALUES($1,$2,0,$3,$4,'committed','{}')", uuid.New(), request, "legacy-"+status, uuid.NewString()); e != nil {
				t.Fatal(e)
			}
			if _, e := queue.Enqueue(ctx, f.pool, "remediation", map[string]any{"version": 1, "request_id": request}); e != nil {
				t.Fatal(e)
			}
		}
		if _, e := f.StoreBase().CaptureObservation(ctx, ObservationSelection{HostID: sf.host, CredentialID: sf.auth.Account().CredentialID(), Consumer: ObservationKensaScan}); e != nil {
			t.Fatal(e)
		}
		if _, e := f.pool.Exec(ctx, "INSERT INTO scan_read_heads(host_record_id) VALUES($1)", sf.host); e != nil {
			t.Fatal(e)
		}
		raw, e := os.ReadFile("../db/migrations/0078_mutation_ownership.sql")
		if e != nil {
			t.Fatal(e)
		}
		up, down, ok := strings.Cut(string(raw), "-- +goose Down")
		if !ok {
			t.Fatal("missing rollback")
		}
		tx, e := f.pool.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		tables := []string{"remediation_requests", "remediation_transactions", "job_queue", "credprotect_submissions", "credprotect_sudo_challenges", "credprotect_sudo_evidence", "credprotect_sudo_profiles", "credprotect_sudo_submission_bindings", "credprotect_classification_events", "credprotect_classification_heads", "credprotect_untransmittable_proofs", "host_observation_heads", "scan_read_heads"}
		snapshot := func() map[string]string {
			t.Helper()
			values := map[string]string{}
			for _, table := range tables {
				var value string
				query := fmt.Sprintf(`SELECT COALESCE(jsonb_agg(to_jsonb(r)-ARRAY['active_mutation_action_id','last_mutation_action_id','protected_mutation','mutation_action_id'] ORDER BY (to_jsonb(r)-ARRAY['active_mutation_action_id','last_mutation_action_id','protected_mutation','mutation_action_id'])::text),'[]')::text FROM %s r`, pgx.Identifier{table}.Sanitize())
				if e := tx.QueryRow(ctx, query).Scan(&value); e != nil {
					t.Fatal(table, e)
				}
				values[table] = value
			}
			return values
		}
		before := snapshot()
		// Empty new authority permits down; legacy data and proof remain present.
		if _, e = tx.Exec(ctx, down); e != nil {
			t.Fatal("empty downgrade", e)
		}
		if _, e = tx.Exec(ctx, up); e != nil {
			t.Fatal("populated upgrade", e)
		}
		after := snapshot()
		for table, want := range before {
			if after[table] != want {
				t.Error("upgrade changed legacy evidence", table)
			}
		}
		var safe bool
		var mutations int
		if e = tx.QueryRow(ctx, "SELECT bool_and(active_mutation_action_id IS NULL AND last_mutation_action_id IS NULL AND protected_mutation IS NULL),(SELECT count(*) FROM mutation_actions) FROM remediation_requests").Scan(&safe, &mutations); e != nil || !safe || mutations != 0 {
			t.Fatal("legacy work gained mutation authority", safe, mutations, e)
		}
		if _, e = tx.Exec(ctx, down); e != nil {
			t.Fatal("restored empty downgrade", e)
		}
	})
}
