package protectedmutation

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/remediation"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// @spec api-remediation
// @ac AC-37
func TestMutationStoredSafeSummary(t *testing.T) {
	t.Run("api-remediation/AC-37", func(t *testing.T) {
		f := newStoreFixture(t, true)
		svc := remediation.NewService(f.pool, nil)
		prior, e := svc.Get(f.ctx, f.request)
		if e != nil || prior.ProtectedMutation != nil {
			t.Fatal("legacy summary must remain unknown", e)
		}
		c, op, claim := fixtureOperation(t, f)
		queued, e := svc.Get(f.ctx, f.request)
		if e != nil || queued.ProtectedMutation == nil || queued.ProtectedMutation.Disposition != "queued" {
			t.Fatal("queued action hidden", queued.ProtectedMutation, e)
		}
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return nil, nil, errors.Join(owssh.ErrNotRecorded, context.Canceled)
		}
		_, _ = c.Apply(f.ctx, op)
		active, e := svc.Get(f.ctx, f.request)
		if e != nil || active.ProtectedMutation == nil || active.ProtectedMutation.Disposition != "in_progress" {
			t.Fatal("active action hidden", active.ProtectedMutation, e)
		}
		outcome, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, outcome)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.store.Finalize(f.ctx, claim, frozen); e != nil {
			t.Fatal(e)
		}
		got, e := svc.Get(f.ctx, f.request)
		if e != nil {
			t.Fatal(e)
		}
		if got.ProtectedMutation == nil || got.ProtectedMutation.Disposition != "not_recorded" || got.ProtectedMutation.Reason != "not_recorded" || !got.ProtectedMutation.Unresolved {
			t.Fatal("recording failure hidden", got.ProtectedMutation)
		}
		items, e := svc.ListRequests(f.ctx, remediation.ListFilter{})
		if e != nil || len(items) != 1 || items[0].ProtectedMutation == nil || *items[0].ProtectedMutation != *got.ProtectedMutation {
			t.Fatal("list/get summary differ", items, e)
		}
	})
}

// @spec api-remediation
// @ac AC-34
func TestMutationJSONEvidencePreservesIntegerIdentity(t *testing.T) {
	t.Run("api-remediation/AC-34", func(t *testing.T) {
		if equalJSON([]byte(`{"value":9007199254740992}`), []byte(`{"value":9007199254740993}`)) {
			t.Fatal("distinct retained pre-state integers compare equal")
		}
		if !equalJSON([]byte(` { "value" : 9007199254740993 } `), []byte(`{"value":9007199254740993}`)) {
			t.Fatal("identical exact integer rejected")
		}
	})
}
