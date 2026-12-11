package protectedmutation

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/google/uuid"
)

// @spec system-retention-sweeper
// @ac AC-22
func TestMutationSchemaRejectsForgedDocuments(t *testing.T) {
	t.Run("system-retention-sweeper/AC-22", func(t *testing.T) {
		cases := []struct{ name, statement string }{
			{"input-source-commit", `i=jsonb_set(i,'{source,source_commit}',to_jsonb(repeat('b',40)));`},
			{"input-engine-version", `i=jsonb_set(i,'{source,engine_version}','"changed"');`},
			{"input-module", `i=jsonb_set(i,'{source,engine_module_sum}','"changed"');`},
			{"input-variant", `i=jsonb_set(i,'{source,variant}','"changed"');`},
			{"input-extra-key", `i=i||'{"untrusted":true}'::jsonb;`},
			{"input-renewed-bound", `i=jsonb_set(i,'{bounds,end_ns}',to_jsonb((i->'bounds'->>'end_ns')::bigint+1));`},
			{"decision-extra-key", `d=d||'{"untrusted":true}'::jsonb;`},
			{"engine-missing-reason", `i=jsonb_set(i,'{execution,failure,primary_reason}','"raw_engine_secret"');`},
			{"effects-invented-journal", `NEW.effects=jsonb_set(NEW.effects,'{journal_ids}',jsonb_build_array('00000000-0000-0000-0000-000000000001'));d=jsonb_set(d,'{effects}',NEW.effects);`},
			{"effects-invented-audit", `NEW.effects=jsonb_set(NEW.effects,'{audit_ids}',jsonb_build_array('00000000-0000-0000-0000-000000000001'));d=jsonb_set(d,'{effects}',NEW.effects);`},
			{"effects-invented-current", `NEW.effects=jsonb_set(NEW.effects,'{current_txn_ids}',jsonb_build_array('00000000-0000-0000-0000-000000000001'));d=jsonb_set(d,'{effects}',NEW.effects);`},
			{"summary-progress", `UPDATE remediation_requests SET protected_mutation=jsonb_set(protected_mutation,'{progress}','"not_started"') WHERE id=(i->>'request_id')::uuid;`},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				f := newStoreFixture(t, true)
				c, op, claim := fixtureOperation(t, f)
				c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
					return &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{{TxnID: uuid.New(), Status: "partially_applied", Evidence: []byte(`{}`)}}}, nil, errors.New("synthetic progress failure")
				}
				_, _ = c.Apply(f.ctx, op)
				outcome, _ := op.Finish(nil)
				frozen, e := f.store.FreezeTerminal(claim, outcome)
				if e != nil {
					t.Fatal(e)
				}
				// A database writer with a valid prefix/hash must still satisfy schema
				// binding. The test never disables a guard or mints an execution permit.
				setup := fmt.Sprintf(`CREATE FUNCTION fixture_mutation_document() RETURNS trigger LANGUAGE plpgsql AS $$ DECLARE i JSONB;d JSONB; BEGIN i=openwatch_mutation_document(NEW.input_bytes,'OW-MUTATION-INPUT/v1');d=openwatch_mutation_document(NEW.decision_bytes,'OW-MUTATION-DECISION/v1'); %s NEW.input_bytes=convert_to('OW-MUTATION-INPUT/v1','UTF8')||decode('00','hex')||convert_to(i::text,'UTF8');NEW.input_sha256=sha256(NEW.input_bytes);d=jsonb_set(d,'{input_sha256}',to_jsonb(encode(NEW.input_sha256,'hex')));NEW.decision_bytes=convert_to('OW-MUTATION-DECISION/v1','UTF8')||decode('00','hex')||convert_to(d::text,'UTF8');NEW.decision_sha256=sha256(NEW.decision_bytes);RETURN NEW;END $$;CREATE TRIGGER aaa_fixture_document BEFORE INSERT ON mutation_receipts FOR EACH ROW EXECUTE FUNCTION fixture_mutation_document()`, tc.statement)
				if _, e = f.pool.Exec(f.ctx, setup); e != nil {
					t.Fatal(e)
				}
				if _, e = f.store.Finalize(f.ctx, claim, frozen); e == nil {
					t.Error("forged terminal state committed")
				}
				var receipts, journal int
				var status string
				if e = f.pool.QueryRow(f.ctx, "SELECT status,(SELECT count(*) FROM mutation_receipts),(SELECT count(*) FROM remediation_transactions) FROM remediation_requests WHERE id=$1", f.request).Scan(&status, &receipts, &journal); e != nil {
					t.Fatal(e)
				}
				if receipts != 0 || journal != 0 || status != "executing" {
					t.Fatal("rejected document left effects", status, receipts, journal)
				}
			})
		}
	})
}

// @spec system-retention-sweeper
// @ac AC-22
func TestMutationSchemaEntryOriginMatrix(t *testing.T) {
	t.Run("system-retention-sweeper/AC-22", func(t *testing.T) {
		for _, tc := range []struct{ name, change string }{
			{"host-revision", `d=jsonb_set(d,'{origin,host_revision}',to_jsonb((d->'origin'->>'host_revision')::bigint+1));`},
			{"credential-revision", `d=jsonb_set(d,'{origin,credential_revision}',to_jsonb((d->'origin'->>'credential_revision')::bigint+1));`},
			{"endpoint", `d=jsonb_set(d,'{origin,endpoint}','"192.0.2.99"');`},
			{"port", `d=jsonb_set(d,'{origin,port}','2222');`},
			{"username", `d=jsonb_set(d,'{origin,username}','"foreign-user"');`},
			{"hostname", `d=jsonb_set(d,'{origin,hostname}','"foreign-host"');`},
			{"missing-origin", `d=d-'origin';`},
			{"extra-key", `d=d||'{"authority":true}'::jsonb;`},
			{"wrong-consumer", `d=jsonb_set(d,'{consumer}','"scan"');`},
			{"null-generation", `d=jsonb_set(d,'{origin,generation}','null');`},
			{"wrong-generation-type", `d=jsonb_set(d,'{origin,generation}','"1"');`},
			{"null-operation", `d=jsonb_set(d,'{operation_id}','null');`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newStoreFixture(t, true)
				c, op, _ := fixtureOperation(t, f)
				calls := 0
				c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
					calls++
					return nil, nil, errors.New("fixture")
				}
				setup := fmt.Sprintf(`CREATE FUNCTION fixture_entry_origin() RETURNS trigger LANGUAGE plpgsql AS $$ DECLARE d JSONB; BEGIN d=convert_from(NEW.origin_bytes,'UTF8')::jsonb;%s NEW.origin_bytes=convert_to(d::text,'UTF8');NEW.origin_sha256=sha256(NEW.origin_bytes);RETURN NEW;END $$;CREATE TRIGGER aaa_fixture_origin BEFORE INSERT ON mutation_entries FOR EACH ROW EXECUTE FUNCTION fixture_entry_origin()`, tc.change)
				if _, e := f.pool.Exec(f.ctx, setup); e != nil {
					t.Fatal(e)
				}
				if _, e := c.Apply(f.ctx, op); e == nil || calls != 0 {
					t.Error("invalid entry reached engine", calls, e)
				}
				var n int
				var hold *uuid.UUID
				if e := f.pool.QueryRow(f.ctx, "SELECT (SELECT count(*) FROM mutation_entries),active_entry_id FROM mutation_host_heads WHERE host_record_id=$1", f.host).Scan(&n, &hold); e != nil || n != 0 || hold != nil {
					t.Fatal("invalid entry persisted", n, hold, e)
				}
			})
		}
	})
}

// @spec system-retention-sweeper
// @ac AC-22
func TestMutationSchemaRetainedIdentityMatrix(t *testing.T) {
	t.Run("system-retention-sweeper/AC-22", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return nil, nil, errors.New("fixture unknown")
		}
		_, _ = c.Apply(f.ctx, op)
		for _, sql := range []string{
			"UPDATE mutation_actions SET actor_type='user',actor_id=gen_random_uuid()",
			"UPDATE mutation_actions SET rule_id='different'",
			"UPDATE mutation_actions SET source_commit=repeat('b',40)",
			"UPDATE mutation_actions SET start_ns=start_ns-1,preentry_ns=preentry_ns-1",
			"UPDATE mutation_actions SET end_ns=end_ns+1,work_ns=work_ns+1",
			"UPDATE mutation_actions SET command_limits='{}'",
			"UPDATE mutation_claims SET lease_token=gen_random_uuid()",
			"UPDATE mutation_claims SET verification='rejected'",
			"UPDATE mutation_claims SET correlation_id='replaced'",
			"UPDATE mutation_entries SET origin_bytes=convert_to('{}','UTF8'),origin_sha256=sha256(convert_to('{}','UTF8'))",
			"UPDATE mutation_entries SET classification_event_id=gen_random_uuid()",
		} {
			if _, e := f.pool.Exec(f.ctx, sql); e == nil {
				t.Error("retained identity changed", sql)
			}
		}
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.store.Finalize(f.ctx, claim, frozen); e != nil {
			t.Fatal(e)
		}
		// A multirow statement cannot erase one hold while redirecting another.
		if _, e = f.pool.Exec(f.ctx, "INSERT INTO mutation_host_heads(host_record_id) VALUES($1)", uuid.New()); e != nil {
			t.Fatal(e)
		}
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		_, e = tx.Exec(f.ctx, "UPDATE mutation_host_heads SET active_entry_id=NULL,last_terminal_action_id=NULL")
		if e == nil {
			_, e = tx.Exec(f.ctx, "SET CONSTRAINTS ALL IMMEDIATE")
		}
		if e == nil {
			e = tx.Commit(f.ctx)
		}
		if e == nil {
			t.Fatal("multirow deferred hold reset committed")
		}
	})
}
