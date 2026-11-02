package protectedmutation

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

type crashFixtureConfig struct {
	DSN           string
	Host, Request uuid.UUID
	Marker        string
}

// @spec api-remediation
// @ac AC-23
func TestMutationProcessDeathAfterEntry(t *testing.T) {
	t.Run("api-remediation/AC-23", func(t *testing.T) {
		if configPath := os.Getenv("OPENWATCH_MUTATION_CRASH_CONFIG"); configPath != "" {
			raw, e := os.ReadFile(configPath)
			if e != nil {
				t.Fatal(e)
			}
			var config crashFixtureConfig
			if json.Unmarshal(raw, &config) != nil {
				t.Fatal("invalid private fixture configuration")
			}
			pool, e := pgxpool.New(context.Background(), config.DSN)
			if e != nil {
				t.Fatal("fixture pool unavailable")
			}
			// Reconstruct the same concrete store in a distinct OS process. No Claim,
			// Operation, Outcome or execution permit crosses the process boundary.
			catalog, _, e := ProductionCatalog()
			if e != nil {
				t.Fatal(e)
			}
			store, e := New(Dependencies{Pool: pool, QueueKey: makeCrashKey(), Observations: credprotect.New(pool), Journal: remediation.NewService(pool, nil), Current: transactionlog.NewWriter(pool, nil), Feed: notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(pool)), Catalog: catalog})
			if e != nil {
				t.Fatal(e)
			}
			store.state.catalogReady = true
			store.state.dependencyReady = true
			f := &storeFixture{store: store, pool: pool, ctx: correlation.Set(context.Background(), "mutation-crash"), host: config.Host, request: config.Request, ceiling: 11 * time.Second}
			c, op, _ := fixtureOperation(t, f)
			c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
				if e := os.WriteFile(config.Marker, []byte("engine-ran"), 0600); e != nil {
					t.Fatal(e)
				}
				return nil, nil, errors.New("unexpected engine")
			}
			c.state.enter = func(ctx context.Context, o *Operation, g *HostGuard) (entryPermit, string, error) {
				_, state, e := store.enter(ctx, o, g)
				if e != nil || state != "committed" {
					t.Fatal(state, e)
				}
				if e = os.WriteFile(config.Marker, []byte("committed-before-engine"), 0600); e != nil {
					t.Fatal(e)
				}
				// Deliberately skip every Go cleanup, matching abrupt process death after
				// the actual PG commit and before consumption of local execution authority.
				os.Exit(23)
				return entryPermit{}, state, e
			}
			_, _ = c.Apply(f.ctx, op)
			t.Fatal("child did not crash")
		}
		f := newStoreFixture(t, true)
		config := crashFixtureConfig{f.pool.Config().ConnConfig.ConnString(), f.host, f.request, filepath.Join(t.TempDir(), "cut")}
		// Use the production binding in both processes while allowing only private
		// synthetic fixture readiness. No runtime catalog support is added.
		catalog, _, e := ProductionCatalog()
		if e != nil {
			t.Fatal(e)
		}
		f.store.state.deps.Catalog = catalog
		path := filepath.Join(t.TempDir(), "private.json")
		raw, e := json.Marshal(config)
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		cmd := exec.Command(os.Args[0], "-test.run=^TestMutationProcessDeathAfterEntry$", "-test.timeout=30s")
		cmd.Env = append(os.Environ(), "OPENWATCH_MUTATION_CRASH_CONFIG="+path)
		output, e := cmd.CombinedOutput()
		var exited *exec.ExitError
		if !errors.As(e, &exited) || exited.ExitCode() != 23 {
			t.Fatalf("child cut failed: %v %s", e, output)
		}
		marker, e := os.ReadFile(config.Marker)
		if e != nil || string(marker) != "committed-before-engine" {
			t.Fatal("engine executed before crash", e)
		}
		var end int64
		var action uuid.UUID
		var entries, receipts int
		var hold *uuid.UUID
		if e = f.pool.QueryRow(f.ctx, "SELECT a.id,a.end_ns,(SELECT count(*) FROM mutation_entries),(SELECT count(*) FROM mutation_receipts),h.active_entry_id FROM mutation_actions a JOIN mutation_host_heads h ON h.host_record_id=a.host_record_id").Scan(&action, &end, &entries, &receipts, &hold); e != nil || entries != 1 || receipts != 0 || hold == nil {
			t.Fatal("crash did not retain entry", entries, receipts, hold, e)
		}
		// A new process may inspect and reconcile only. Persistent entry observation
		// cannot recreate the lost execution capability or repeat the engine.
		early, e := f.store.ReconcileUnknown(f.ctx, 10)
		if e != nil || early.Recorded != 0 {
			t.Fatal(early, e)
		}
		timer := time.NewTimer(time.Until(time.Unix(0, end)) + 20*time.Millisecond)
		defer timer.Stop()
		<-timer.C
		recovered, e := f.store.ReconcileUnknown(f.ctx, 10)
		if e != nil || recovered.Recorded != 1 {
			t.Fatal(recovered, e)
		}
		var decision, reason, status string
		if e = f.pool.QueryRow(f.ctx, "SELECT r.decision,r.reason,q.status,h.active_entry_id FROM mutation_receipts r JOIN job_queue q ON q.id=r.job_id JOIN mutation_host_heads h ON h.host_record_id=$2 WHERE r.action_id=$1", action, f.host).Scan(&decision, &reason, &status, &hold); e != nil || decision != "progress_unknown" || reason != "recording_unknown" || status != "failed" || hold == nil {
			t.Fatal(decision, reason, status, hold, e)
		}
		again, e := f.store.ReconcileUnknown(f.ctx, 10)
		if e != nil || again.Recorded != 0 {
			t.Fatal(again, e)
		}
		marker, e = os.ReadFile(config.Marker)
		if e != nil || string(marker) != "committed-before-engine" {
			t.Fatal("recovery replayed engine", e)
		}
	})
}
func makeCrashKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = 31
	}
	return key
}
