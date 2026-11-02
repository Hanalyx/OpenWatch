package protectedmutation

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/google/uuid"
)

// @spec system-retention-sweeper
// @ac AC-21
func TestMutationRetainsUnconfirmedClassificationHistory(t *testing.T) {
	t.Run("system-retention-sweeper/AC-21", func(t *testing.T) {
		f := newStoreFixture(t, true)
		var head uuid.UUID
		c, op, claim := fixtureOperation(t, f, func(store *credprotect.Store, credential uuid.UUID) {
			for _, scope := range []credprotect.Scope{credprotect.ScopeLocal, credprotect.ScopeUnconfirmed} {
				account, e := store.PrepareAccount(f.ctx, f.host, credential)
				if e != nil {
					t.Fatal(e)
				}
				change, e := store.Classify(f.ctx, credprotect.ClassificationRequest{Account: account, To: credprotect.Target{Scope: scope}, ExpectedHead: head, Actor: credprotect.ClassificationActor{Type: "service", ID: uuid.New()}, Basis: "fixture classification"})
				if e != nil {
					t.Fatal(e)
				}
				head = change.EventID
			}
		})
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return nil, nil, errors.New("fixture unknown")
		}
		_, _ = c.Apply(f.ctx, op)
		var event *uuid.UUID
		if e := f.pool.QueryRow(f.ctx, "SELECT classification_event_id FROM mutation_entries WHERE action_id=$1", claim.state.payload.ActionID).Scan(&event); e != nil {
			t.Fatal(e)
		}
		if event == nil || *event != head {
			t.Fatal("unconfirmed classification lost history link", event, head)
		}
	})
}

// @spec system-retention-sweeper
// @ac AC-22
func TestMutationClassificationMatchesEffectiveBinding(t *testing.T) {
	t.Run("system-retention-sweeper/AC-22", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f, func(store *credprotect.Store, credential uuid.UUID) {
			a, e := store.PrepareAccount(f.ctx, f.host, credential)
			if e != nil {
				t.Fatal(e)
			}
			_, e = store.Classify(f.ctx, credprotect.ClassificationRequest{Account: a, To: credprotect.Target{Scope: credprotect.ScopeLocal}, Actor: credprotect.ClassificationActor{Type: "service", ID: uuid.New()}, Basis: "fixture old username"})
			if e != nil {
				t.Fatal(e)
			}
			if _, e = f.pool.Exec(f.ctx, "UPDATE credentials SET username='different' WHERE id=$1", credential); e != nil {
				t.Fatal(e)
			}
		})
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return nil, nil, errors.New("fixture unknown")
		}
		_, _ = c.Apply(f.ctx, op)
		var event *uuid.UUID
		if e := f.pool.QueryRow(f.ctx, "SELECT classification_event_id FROM mutation_entries WHERE action_id=$1", claim.state.payload.ActionID).Scan(&event); e != nil {
			t.Fatal(e)
		}
		if event != nil {
			t.Fatal("old username classification attached to a different effective account", event)
		}
	})
}
