//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/retention"
)

// @spec system-credential-protection
// @ac AC-110
// @spec system-retention-sweeper
// @ac AC-01
// @ac AC-02
func TestObservationHistoryPruningPreservesOrdering(t *testing.T) {
	t.Run("system-credential-protection/AC-110", func(t *testing.T) {
		t.Run("system-retention-sweeper/AC-01", func(t *testing.T) {
			t.Run("system-retention-sweeper/AC-02", func(t *testing.T) {
				f := newFixture(t)
				ctx := context.Background()
				h := f.host()
				o, err := f.store.CaptureObservation(ctx, ObservationSelection{HostID: h, Consumer: ObservationBanner})
				if err != nil {
					t.Fatal(err)
				}
				var before string
				err = f.store.WithObservationWrite(ctx, o, func(w ObservationWrite) error {
					m, e := MergeObservations(NewObservationState(), w, map[string]FieldObservation{"banner": {Evaluation: ObservationEvaluated, Value: json.RawMessage(`true`), ObservedAt: time.Now()}})
					if e != nil {
						return e
					}
					raw, e := json.Marshal(m.State)
					if e != nil {
						return e
					}
					if _, e = w.DB().Exec(ctx, `INSERT INTO host_liveness(host_id,reachability_status,observation_state) VALUES($1,'reachable',$2)`, h, raw); e != nil {
						return e
					}
					p, e := json.Marshal(o.Provenance())
					if e != nil {
						return e
					}
					_, e = w.DB().Exec(ctx, `INSERT INTO host_monitoring_history(host_id,check_time,monitoring_state,operation_id,observation_generation,observation_origin,observation_disposition) VALUES($1,now()-interval '10 years','online',$2,$3,$4,'applied')`, h, o.Provenance().OperationID, o.Provenance().Generation, p)
					return e
				})
				if err != nil {
					t.Fatal(err)
				}
				if err = f.pool.QueryRow(ctx, `SELECT observation_state::text FROM host_liveness WHERE host_id=$1`, h).Scan(&before); err != nil {
					t.Fatal(err)
				}
				policy, ok := retention.Lookup("host_monitoring_history")
				if !ok || policy.State != retention.StateUndecided || policy.Eligible() {
					t.Fatal("history retention policy expanded", policy)
				}
				if err = retention.NewSweeper(f.pool, nil).Sweep(ctx); err != nil {
					t.Fatal(err)
				}
				var count int
				if err = f.pool.QueryRow(ctx, `SELECT count(*) FROM host_monitoring_history WHERE host_id=$1`, h).Scan(&count); err != nil || count != 1 {
					t.Fatal("sweeper pruned undecided history", count, err)
				}
				// An explicit history-only prune is not a new scheduled retention policy.
				if _, err = f.pool.Exec(ctx, `DELETE FROM host_monitoring_history WHERE host_id=$1`, h); err != nil {
					t.Fatal(err)
				}
				var after string
				var generation int64
				if err = f.pool.QueryRow(ctx, `SELECT l.observation_state::text,h.generation FROM host_liveness l JOIN host_observation_heads h USING(host_id) WHERE host_id=$1`, h).Scan(&after, &generation); err != nil {
					t.Fatal(err)
				}
				if before != after || generation != o.Provenance().Generation {
					t.Fatal("prune changed live provenance or watermark")
				}
				next, err := f.store.CaptureObservation(ctx, ObservationSelection{HostID: h, Consumer: ObservationBanner})
				if err != nil || next.Provenance().Generation != generation+1 {
					t.Fatal("generation reset after history prune", err)
				}
			})
		})
	})
}
