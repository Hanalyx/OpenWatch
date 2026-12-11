package protectedmutation

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Hanalyx/openwatch/internal/mutationresult"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
)

// @spec system-retention-sweeper
// @ac AC-22
func TestMutationSchemaRejectsInvalidState(t *testing.T) {
	t.Run("system-retention-sweeper/AC-22", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		ctx := context.Background()
		for _, name := range []string{"mutation_host_heads", "mutation_actions", "mutation_claims", "mutation_entries", "mutation_receipts", "mutation_submission_links"} {
			var exists bool
			if err := pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", name).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if !exists {
				t.Fatalf("missing mutation schema: %s", name)
			}
		}
		host := uuid.New()
		if _, err := pool.Exec(ctx, "INSERT INTO mutation_host_heads(host_record_id) VALUES($1)", host); err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{
			"DELETE FROM mutation_host_heads",
			"TRUNCATE mutation_host_heads CASCADE",
			"UPDATE mutation_host_heads SET host_record_id='00000000-0000-0000-0000-000000000001'",
		} {
			if _, err := pool.Exec(ctx, statement); err == nil {
				t.Errorf("retained identity accepted %s", statement)
			}
		}
	})
}

// @spec system-retention-sweeper
// @ac AC-22
func TestMutationOwnedRequestCannotReset(t *testing.T) {
	t.Run("system-retention-sweeper/AC-22", func(t *testing.T) {
		for _, statement := range []string{"UPDATE remediation_requests SET status='approved' WHERE id=$1", "UPDATE remediation_requests SET active_mutation_action_id=NULL WHERE id=$1"} {
			t.Run(statement, func(t *testing.T) {
				f := newStoreFixture(t, true)
				c, op, _ := fixtureOperation(t, f)
				c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
					return nil, nil, errors.New("fixture entered failure")
				}
				_, _ = c.Apply(f.ctx, op)
				if _, e := f.pool.Exec(f.ctx, statement, f.request); e == nil {
					t.Fatal("owned request reset without terminal receipt")
				}
			})
		}
	})
}

// @spec system-job-queue
// @ac AC-18
func TestMutationQueueCannotReplaceEntryOwnership(t *testing.T) {
	t.Run("system-job-queue/AC-18", func(t *testing.T) {
		for _, mode := range []string{"lease", "payload", "correlation", "type", "defer", "retire"} {
			t.Run(mode, func(t *testing.T) {
				f := newStoreFixture(t, true)
				c, op, claim := fixtureOperation(t, f)
				c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
					return nil, nil, errors.New("entered fixture")
				}
				_, _ = c.Apply(f.ctx, op)
				statement := ""
				args := []any{claim.Lease().JobID}
				switch mode {
				case "lease":
					statement = "UPDATE job_queue SET lease_token=$2 WHERE id=$1"
					args = append(args, uuid.New())
				case "payload":
					statement = "UPDATE job_queue SET payload=jsonb_set(payload,'{host_id}',to_jsonb($2::text)) WHERE id=$1"
					args = append(args, uuid.NewString())
				case "correlation":
					statement = "UPDATE job_queue SET correlation_id='replaced' WHERE id=$1"
				case "type":
					statement = "UPDATE job_queue SET job_type='scan' WHERE id=$1"
				case "defer":
					statement = "UPDATE job_queue SET status='pending',lease_token=NULL WHERE id=$1"
				case "retire":
					statement = "UPDATE job_queue SET status='failed',lease_token=NULL WHERE id=$1"
				}
				if _, e := f.pool.Exec(f.ctx, statement, args...); e == nil {
					t.Fatal("entered queue ownership changed", mode)
				}
			})
		}
	})
}

// @spec system-retention-sweeper
// @ac AC-22
func TestMutationTwoEntriesRejectBeforeDeferredEffects(t *testing.T) {
	t.Run("system-retention-sweeper/AC-22", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		origin := entryOrigin{Version: 1, ActionID: claim.state.payload.ActionID, OperationID: op.state.id, Consumer: string(op.state.origin.Consumer()), Kind: "apply", RuleID: claim.state.payload.RuleID, Origin: op.state.origin.Provenance()}
		raw, e := json.Marshal(origin)
		if e != nil {
			t.Fatal(e)
		}
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		_, e = tx.Exec(f.ctx, `INSERT INTO mutation_entries(id,action_id,job_id,claim_id,lease_token,host_record_id,origin_bytes,origin_sha256,entered_at) SELECT id,$1,$2,$3,$4,$5,$6,sha256($6),clock_timestamp() FROM unnest($7::uuid[]) id`, claim.state.payload.ActionID, claim.Lease().JobID, claim.state.id, claim.Lease().Token, f.host, raw, []uuid.UUID{uuid.New(), uuid.New()})
		var pg *pgconn.PgError
		if !errors.As(e, &pg) || pg.Code != "23505" {
			t.Error("two entry rows did not meet immediate uniqueness rejection", e)
		}
		if e = tx.Rollback(f.ctx); e != nil {
			t.Fatal(e)
		}
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return nil, nil, errors.New("synthetic single-entry control")
		}
		_, _ = c.Apply(f.ctx, op)
		var entries int
		if e = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mutation_entries WHERE action_id=$1", claim.state.payload.ActionID).Scan(&entries); e != nil || entries != 1 {
			t.Fatal("restored entry control", entries, e)
		}
	})
}
