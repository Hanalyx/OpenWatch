package scheduler

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

// @spec system-intelligence-scheduler
// @ac AC-18
func TestProtectedDeferralCadence(t *testing.T) {
	t.Run("system-intelligence-scheduler/AC-18", func(t *testing.T) {
		for _, reason := range []credprotect.FailureReason{credprotect.FailureBlocked, credprotect.FailureSlotBusy, credprotect.FailureAdmissionExpired, credprotect.FailureAccountChanged, credprotect.FailureNoProfile, credprotect.FailureProtectionUnavailable, credprotect.FailureTransport} {
			t.Run(string(reason), func(t *testing.T) {
				pool := freshDBScheduler(t)
				host := insertSchedHost(t, pool, "deferral")
				ctx := context.Background()
				at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
				if _, err := pool.Exec(ctx, `INSERT INTO host_intelligence_state(host_id,snapshot,collected_at) VALUES($1,'{}',$2)`, host, at); err != nil {
					t.Fatal(err)
				}
				if _, err := pool.Exec(ctx, `INSERT INTO host_backoff_state(host_id,probe_type,consecutive_failures,suppress_until,last_error_code) VALUES($1,'intel',2,$2,'old')`, host, at); err != nil {
					t.Fatal(err)
				}
				calls := 0
				svc := NewService(pool, &stubRunner{run: func(context.Context, uuid.UUID) error {
					calls++
					return credprotect.NewAttemptFailure(reason, nil, nil)
				}}).WithConfigLoader(func(context.Context) (systemconfig.IntelligenceConfig, error) {
					return systemconfig.IntelligenceConfig{IntervalSec: 1800}, nil
				})
				svc.dispatchHost(ctx, host)
				var failures int
				var code string
				var suppressed time.Time
				if err := pool.QueryRow(ctx, `SELECT consecutive_failures,last_error_code,suppress_until FROM host_backoff_state WHERE host_id=$1 AND probe_type='intel'`, host).Scan(&failures, &code, &suppressed); err != nil {
					t.Fatal(err)
				}
				var next *time.Time
				var collected time.Time
				var snapshot, state string
				if err := pool.QueryRow(ctx, `SELECT next_intelligence_at,collected_at,snapshot::text,observation_state::text FROM host_intelligence_state WHERE host_id=$1`, host).Scan(&next, &collected, &snapshot, &state); err != nil {
					t.Fatal(err)
				}
				if reason == credprotect.FailureTransport {
					if failures != 3 || !suppressed.After(time.Now()) {
						t.Fatal("transport failure lost backoff", failures, suppressed)
					}
				} else {
					if failures != 2 || code != "old" || !suppressed.Equal(at) {
						t.Errorf("deferral changed network backoff: %d %s %v", failures, code, suppressed)
					}
					if next == nil || time.Until(*next) < 29*time.Minute || time.Until(*next) > 31*time.Minute {
						t.Error("deferral did not advance normal cadence", next)
					}
				}
				if calls != 1 || !collected.Equal(at) || snapshot != "{}" || state != "{\"fields\": {}, \"version\": 1}" {
					t.Fatal("schedule changed observations or replayed", calls, collected, snapshot, state)
				}
			})
		}
	})
}

// @spec system-intelligence-scheduler
// @ac AC-18
func TestCadenceEntersGuardBeforeProjection(t *testing.T) {
	t.Run("system-intelligence-scheduler/AC-18", func(t *testing.T) {
		pool := freshDBScheduler(t)
		host := insertSchedHost(t, pool, "guard-first")
		ctx := context.Background()
		if _, err := pool.Exec(ctx, `CREATE FUNCTION test_cadence_guard() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NOT COALESCE(openwatch_sudo_has_guard(NEW.host_id,true),false) THEN RAISE EXCEPTION 'cadence entered projection before guard'; END IF; RETURN NEW; END $$; CREATE TRIGGER aaa_test_cadence_guard BEFORE INSERT ON host_intelligence_state FOR EACH ROW EXECUTE FUNCTION test_cadence_guard()`); err != nil {
			t.Fatal(err)
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if err = NewService(pool, nil).recordSuccess(ctx, tx, host, systemconfig.DefaultIntelligence()); err != nil {
			t.Fatal(err)
		}
		if err = tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
	})
}
