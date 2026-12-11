package protectedmutation

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

type noMutationRows struct {
	remediation.DBTX
	needle string
}

func (db noMutationRows) Exec(ctx context.Context, q string, args ...any) (pgconn.CommandTag, error) {
	if strings.Contains(q, db.needle) {
		return pgconn.NewCommandTag("INSERT 0 0"), nil
	}
	return db.DBTX.Exec(ctx, q, args...)
}

// @spec api-remediation
// @ac AC-35
func TestMutationJournalRequiresAffectedRow(t *testing.T) {
	t.Run("api-remediation/AC-35", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{{TxnID: uuid.New(), Status: "partially_applied", Evidence: []byte(`{}`)}}}, nil, errors.New("synthetic partial")
		}
		_, _ = c.Apply(f.ctx, op)
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		in := frozen.state.input
		decision := chooseDecision(f.ctx, frozen, remediation.StatusExecuting, "current")
		_, e = f.store.state.deps.Journal.RecordMutationWith(f.ctx, noMutationRows{tx, "INSERT INTO remediation_transactions"}, remediation.MutationRecord{ActionID: in.ActionID, RequestID: in.RequestID, HostID: in.HostID, EntryID: *in.EntryID, Kind: mutationjob.Apply, RuleID: in.RuleID, InputSHA256: frozen.state.digest, Execution: in.Execution, Decision: decision, EngineVersion: in.Source.EngineVersion})
		if e == nil {
			t.Fatal("journal writer reported effects after zero inserted rows")
		}
	})
}

// @spec system-notifications
// @ac AC-27
func TestMutationFeedRequiresAffectedRow(t *testing.T) {
	t.Run("system-notifications/AC-27", func(t *testing.T) {
		f := newStoreFixture(t, true)
		if _, e := f.pool.Exec(f.ctx, "INSERT INTO user_roles(user_id,role_id) SELECT requested_by,'security_admin' FROM remediation_requests WHERE id=$1", f.request); e != nil {
			t.Fatal(e)
		}
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = tx.Rollback(f.ctx) }()
		_, e = f.store.state.deps.Feed.RemediationFailedWith(f.ctx, noMutationRows{tx, "INSERT INTO notifications"}, notifyfeed.MutationFailure{ActionID: uuid.New(), RequestID: f.request, HostID: f.host, RuleID: "mutation-fixture", Disposition: "failed", Reason: "engine_failed", OriginDisposition: "current", CompletedAt: time.Now().UTC()})
		if e == nil {
			t.Fatal("feed writer reported effects after zero inserted rows")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-33
func TestMutationUnavailableCaptureRecordsUnknown(t *testing.T) {
	t.Run("system-kensa-executor/AC-33", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{{TxnID: uuid.New(), Status: "committed", PreStates: []mutationresult.PreState{{Data: map[string]any{"oversized": strings.Repeat("x", 17<<20)}}}}}}, nil, nil
		}
		_, e := c.Apply(f.ctx, op)
		if e == nil {
			t.Fatal("uncapturable result reported success")
		}
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		if frozen.state.input.Execution.ResultState != "unavailable" || frozen.state.input.Execution.Apply != nil {
			t.Error("lost snapshot retained a captured-present claim", frozen.state.input.Execution.ResultState)
		}
		if _, e = f.store.Finalize(f.ctx, claim, frozen); e != nil {
			t.Fatal("capture loss cannot record unknown", e)
		}
		var decision string
		var hold *uuid.UUID
		if e = f.pool.QueryRow(f.ctx, "SELECT r.decision,h.active_entry_id FROM mutation_receipts r JOIN mutation_actions a ON a.id=r.action_id JOIN mutation_host_heads h ON h.host_record_id=a.host_record_id WHERE r.action_id=$1", claim.state.payload.ActionID).Scan(&decision, &hold); e != nil || decision != "not_recorded" || hold == nil {
			t.Fatal("capture loss promoted or cleared", decision, hold, e)
		}
	})
}
