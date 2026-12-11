package discovery

import (
	"context"
	"errors"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
)

// @spec system-host-discovery
// @ac AC-35
func TestDiscoveryEarlyFailureFinalizesOnlyLease(t *testing.T) {
	t.Run("system-host-discovery/AC-35", func(t *testing.T) {
		for _, fault := range []string{"composition", "connectivity", "cadence", "capture", "cancel", "recording"} {
			t.Run(fault, func(t *testing.T) {
				f, service, _ := discoveryFixture(t, nil, nil)
				ctx, cancel := context.WithCancel(testCtx(t))
				defer cancel()
				lease := claimLease(t, f.Pool, f.Host)
				sentinel := errors.New("isolated configuration refusal")
				switch fault {
				case "composition":
					service = NewService(f.Pool, nil, nil)
				case "connectivity", "recording":
					service.WithConnectivityLoader(func(context.Context) (systemconfig.ConnectivityConfig, error) {
						return systemconfig.ConnectivityConfig{}, sentinel
					})
				case "cadence":
					service.WithDiscoveryConfigLoader(func(context.Context) (systemconfig.DiscoveryConfig, error) {
						return systemconfig.DiscoveryConfig{}, sentinel
					})
				case "capture":
					if _, err := f.Pool.Exec(ctx, `UPDATE hosts SET deleted_at=now() WHERE id=$1`, f.Host); err != nil {
						t.Fatal(err)
					}
				case "cancel":
					service.WithConnectivityLoader(func(c context.Context) (systemconfig.ConnectivityConfig, error) {
						cancel()
						return systemconfig.ConnectivityConfig{}, c.Err()
					})
				}
				if fault == "recording" {
					if _, err := f.Pool.Exec(ctx, `CREATE FUNCTION early_record_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture early recording fault'; END $$; CREATE TRIGGER early_record_fault BEFORE UPDATE ON job_queue FOR EACH ROW EXECUTE FUNCTION early_record_fault()`); err != nil {
						t.Fatal(err)
					}
				}
				_, err := service.Discover(ctx, f.Host, lease)
				if err == nil {
					t.Fatal("early failure became success")
				}
				if fault == "cancel" && !errors.Is(err, context.Canceled) {
					t.Fatal("cancel identity lost", err)
				}
				state, reason := jobState(t, f.Pool, lease.JobID)
				if fault == "recording" {
					var refusal *credprotect.AttemptFailure
					if !errors.As(err, &refusal) || refusal.Reason != credprotect.FailureNotRecorded || state != "processing" {
						t.Fatal("recording refusal hidden", state, err)
					}
				} else if state != "failed" || reason == "" {
					t.Fatal("early failure left lease processing", state, err)
				}
				if f.Authentications.Load() != 0 || f.Execs.Load() != 0 || f.StdinBytes.Load() != 0 {
					t.Fatal("early refusal reached SSH")
				}
				var facts, backoff, submissions int
				if err := f.Pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM host_system_info WHERE host_id=$1),(SELECT count(*) FROM host_discovery_backoff WHERE host_id=$1),(SELECT count(*) FROM credprotect_submissions)`, f.Host).Scan(&facts, &backoff, &submissions); err != nil {
					t.Fatal(err)
				}
				if facts != 0 || backoff != 0 || submissions != 0 {
					t.Fatal("local refusal created remote state", facts, backoff, submissions)
				}
			})
		}
	})
}
