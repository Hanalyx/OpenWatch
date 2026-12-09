package protectedmutation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type storeFixture struct {
	store         *Store
	pool          *pgxpool.Pool
	ctx           context.Context
	host, request uuid.UUID
	ceiling       time.Duration
}

func newStoreFixture(t *testing.T, admitFixture bool) *storeFixture {
	t.Helper()
	p := dbtest.FreshPool(t)
	ctx := correlation.Set(context.Background(), "mutation-fixture")
	owner, host, request := uuid.New(), uuid.New(), uuid.New()
	if _, err := p.Exec(ctx, "INSERT INTO users(id,username,email,password_hash) VALUES($1,'mutation-owner','mutation@example.test','fixture')", owner); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, "INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'mutation-host','192.0.2.44',$2)", host, owner); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Exec(ctx, "INSERT INTO remediation_requests(id,host_id,rule_id,status,requested_by) VALUES($1,$2,'mutation-fixture','approved',$3)", request, host, owner); err != nil {
		t.Fatal(err)
	}
	s, err := New(Dependencies{Pool: p, QueueKey: bytes.Repeat([]byte{31}, 32), Observations: credprotect.New(p), Journal: remediation.NewService(p, nil), Current: transactionlog.NewWriter(nil, nil), Feed: notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(nil)), Catalog: CatalogBinding{SourceCommit: strings.Repeat("a", 40), SourcePin: "fixture-source", EnginePin: "fixture-engine", EngineVersion: "v0.10.0", EngineModuleSum: "fixture-module", Variant: "fixture", SHA256: sha256.Sum256([]byte("fixed-fixture"))}})
	if err != nil {
		t.Fatal(err)
	}
	// This package-private test setting is not compiled into production.
	if admitFixture {
		s.state.catalogReady = true
		s.state.dependencyReady = true
	}
	return &storeFixture{store: s, pool: p, ctx: ctx, host: host, request: request}
}
func (f *storeFixture) enqueue(t *testing.T) EnqueueResult {
	t.Helper()
	r, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, Kind: mutationjob.Apply, Actor: audit.SystemActor()})
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func (f *storeFixture) claim(t *testing.T) (Claim, *credprotect.MutationBudget) {
	t.Helper()
	f.enqueue(t)
	return f.claimPending(t)
}
func (f *storeFixture) claimPending(t *testing.T) (Claim, *credprotect.MutationBudget) {
	t.Helper()
	j, ctx, e := queue.Dequeue(f.ctx, f.pool)
	if e != nil {
		t.Fatal(e)
	}
	v, e := f.store.VerifyJob(j)
	if e != nil {
		t.Fatal(e)
	}
	ceiling := f.ceiling
	if ceiling == 0 {
		ceiling = time.Minute
	}
	b, e := credprotect.NewMutationBudget(ctx, ceiling)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(b.Close)
	r, e := f.store.BindClaim(ctx, j, v, b)
	if e != nil || r.RecordOnly {
		t.Fatalf("bind %+v %v", r, e)
	}
	return r.Claim, r.Budget
}

// @spec api-remediation
// @ac AC-29
func TestMutationProductionCatalogUnavailable(t *testing.T) {
	t.Run("api-remediation/AC-29", func(t *testing.T) {
		f := newStoreFixture(t, false)
		if _, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, Kind: mutationjob.Apply, Actor: audit.SystemActor()}); !errors.Is(e, ErrCatalogUnavailable) {
			t.Fatal("unreviewed catalog admitted", e)
		}
		var n int
		if e := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM mutation_actions").Scan(&n); e != nil || n != 0 {
			t.Fatal("unavailable created action", n, e)
		}
	})
}

// @spec api-remediation
// @ac AC-26
func TestMutationDurableClaims(t *testing.T) {
	t.Run("api-remediation/AC-26", func(t *testing.T) {
		f := newStoreFixture(t, true)
		r := f.enqueue(t)
		var wg sync.WaitGroup
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, Kind: mutationjob.Apply, Actor: audit.SystemActor()})
				if e != nil || got.ActionID != r.ActionID || got.JobID != r.JobID || !got.Existing {
					t.Error("duplicate identity", got, e)
				}
			}()
		}
		wg.Wait()
		j, ctx, e := queue.Dequeue(f.ctx, f.pool)
		if e != nil {
			t.Fatal(e)
		}
		v, e := f.store.VerifyJob(j)
		if e != nil {
			t.Fatal(e)
		}
		b, _ := credprotect.NewMutationBudget(ctx, time.Minute)
		defer b.Close()
		first, e := f.store.BindClaim(ctx, j, v, b)
		if e != nil || first.RecordOnly {
			t.Fatal("first claim", e)
		}
		if _, e = json.Marshal(first.Claim); e == nil {
			t.Fatal("claim serialized")
		}
		b2, _ := credprotect.NewMutationBudget(ctx, time.Minute)
		defer b2.Close()
		again, e := f.store.BindClaim(ctx, j, v, b2)
		if e != nil || !again.RecordOnly || again.Budget.Bounds() != first.Budget.Bounds() {
			t.Fatal("claim rebound execution or renewed time", e)
		}
		bad := *j
		bad.LeaseToken = uuid.New()
		if _, e = f.store.BindClaim(ctx, &bad, v, b2); e == nil {
			t.Fatal("stale lease claimed")
		}
		var actions, claims, jobs int
		e = f.pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM mutation_actions),(SELECT count(*) FROM mutation_claims),(SELECT count(*) FROM job_queue)").Scan(&actions, &claims, &jobs)
		if e != nil || actions != 1 || claims != 1 || jobs != 1 {
			t.Fatal("duplicate durable identity", actions, claims, jobs, e)
		}
	})
}

// @spec api-remediation
// @ac AC-29
func TestMutationDependencyCannotBeImpliedByCatalog(t *testing.T) {
	t.Run("api-remediation/AC-29", func(t *testing.T) {
		f := newStoreFixture(t, false)
		f.store.state.catalogReady = true
		if _, e := f.store.Enqueue(f.ctx, EnqueueRequest{RequestID: f.request, Kind: mutationjob.Apply, Actor: audit.SystemActor()}); !errors.Is(e, ErrDependencyUnavailable) {
			t.Fatal("catalog implied dependency acceptance", e)
		}
	})
}

// @spec api-remediation
// @ac AC-26
func TestMutationCanceledBudgetCannotBindAuthority(t *testing.T) {
	t.Run("api-remediation/AC-26", func(t *testing.T) {
		f := newStoreFixture(t, true)
		f.enqueue(t)
		job, jobCtx, e := queue.Dequeue(f.ctx, f.pool)
		if e != nil {
			t.Fatal(e)
		}
		verified, e := f.store.VerifyJob(job)
		if e != nil {
			t.Fatal(e)
		}
		parent, cancel := context.WithCancel(jobCtx)
		budget, e := credprotect.NewMutationBudget(parent, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer budget.Close()
		cancel()
		// A different live DB context must not revive the canceled original scope.
		begun, e := f.store.BindClaim(f.ctx, job, verified, budget)
		if e == nil && !begun.RecordOnly {
			t.Error("canceled budget bound executable claim")
		}
		var initialized bool
		if e = f.pool.QueryRow(f.ctx, "SELECT start_ns IS NOT NULL FROM mutation_actions WHERE job_id=$1", job.ID).Scan(&initialized); e != nil {
			t.Fatal(e)
		}
		if initialized {
			t.Fatal("canceled scope initialized valid action bounds")
		}
	})
}
