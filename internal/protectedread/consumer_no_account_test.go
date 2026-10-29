package protectedread_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
	"github.com/Hanalyx/openwatch/internal/intelligence/discovery"
)

// @spec system-os-intelligence
// @ac AC-24
// @spec system-host-discovery
// @ac AC-35
func TestConsumersWithoutAccountRecordRefusal(t *testing.T) {
	run := func(t *testing.T, kind string) {
		f := newReadFixture(t, 127, "1001\n", "ops")
		ctx := correlation.Set(context.Background(), correlation.Generate(correlation.PrefixRequest))
		if _, err := f.pool.Exec(ctx, `UPDATE credentials SET is_active=false WHERE id=$1`, f.credential); err != nil {
			t.Fatal(err)
		}
		table := "host_intelligence_state"
		key := "users.passwd"
		var runErr error
		if kind == "collector" {
			_, runErr = collector.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service).RunCycle(ctx, f.host)
		} else {
			table = "host_system_info"
			key = "os_release"
			lease, ok, err := discovery.ClaimRun(ctx, f.pool, f.host)
			if err != nil || !ok {
				t.Fatal(err)
			}
			_, runErr = discovery.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service).Discover(ctx, f.host, lease)
			var status string
			if err = f.pool.QueryRow(ctx, `SELECT status FROM job_queue WHERE id=$1`, lease.JobID).Scan(&status); err != nil || status != "completed" {
				t.Fatal("no-account lease stayed active", status, err)
			}
			queued, err := discovery.Enqueue(ctx, f.pool, f.host, time.Now())
			if err != nil || queued {
				t.Error("no-account refusal immediately requeued", err)
			}
		}
		if runErr == nil || f.execs.Load() != 0 || f.stdinBytes.Load() != 0 {
			t.Fatal("missing account reached network or became success", runErr)
		}
		var raw []byte
		if err := f.pool.QueryRow(ctx, `SELECT observation_state FROM `+table+` WHERE host_id=$1`, f.host).Scan(&raw); err != nil {
			t.Fatal("refusal attempt not recorded", err)
		}
		var state credprotect.ObservationState
		if err := json.Unmarshal(raw, &state); err != nil {
			t.Fatal(err)
		}
		field := state.Fields[key]
		if field.Evaluation != credprotect.ObservationNotEvaluated || field.Reason == "" || field.ValueOrigin != nil || field.ObservedAt != nil || field.Generation < 1 {
			t.Fatal("refusal minted a value or lost attempt", field)
		}
	}
	t.Run("system-os-intelligence/AC-24", func(t *testing.T) { run(t, "collector") })
	t.Run("system-host-discovery/AC-35", func(t *testing.T) { run(t, "discovery") })
}
