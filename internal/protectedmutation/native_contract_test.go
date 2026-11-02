package protectedmutation

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/mutationresult"
)

// @spec system-kensa-executor
// @ac AC-36
func TestMutationCompiledCatalogUnavailable(t *testing.T) {
	t.Run("system-kensa-executor/AC-36", func(t *testing.T) {
		binding, coverage, e := ProductionCatalog()
		if e != nil {
			t.Fatal(e)
		}
		if !binding.valid() || coverage.AdmittedVariants != 0 || coverage.RuntimeVariantsComplete || coverage.DependencyAccepted {
			t.Fatal("unreviewed mutation coverage declared complete", coverage)
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-72
func TestMutationPrivateFactoryBinding(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-72", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, _ := fixtureOperation(t, f)
		if _, e := newMutationFactory(op); e == nil {
			t.Fatal("transport created before private entry permit")
		}
		c.state.run = func(ctx context.Context, o *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			factory, e := newMutationFactory(o)
			if e != nil {
				return nil, nil, e
			}
			wrong := o.hostConfig()
			wrong.User = "redirected"
			if _, e = factory.Connect(ctx, wrong); e == nil {
				t.Fatal("conflicting host config connected")
			}
			if _, e = factory.Connect(ctx, o.hostConfig()); e == nil {
				t.Fatal("refused operation regained connection")
			}
			return nil, nil, e
		}
		_, e := c.Apply(f.ctx, op)
		if e == nil {
			t.Fatal("host config rejection vanished")
		}
		if e := (&mutationTransport{op: op}).Put(context.Background(), "a", "b", 0600); e == nil {
			t.Fatal("Put supported")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-38
func TestMutationNativePreparationRefusesWholeVariant(t *testing.T) {
	t.Run("system-kensa-executor/AC-38", func(t *testing.T) {
		f := newStoreFixture(t, true)
		_, op, claim := fixtureOperation(t, f)
		if e := prepareNative(op); e == nil {
			t.Fatal("unsupported native operation accepted")
		}
		var count int
		if e := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mutation_entries WHERE action_id=$1", claim.state.payload.ActionID).Scan(&count); e != nil || count != 0 {
			t.Fatal("refusal entered action", count, e)
		}
	})
}
