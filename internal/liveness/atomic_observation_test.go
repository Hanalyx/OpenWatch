package liveness

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
)

// @spec system-liveness-loop
// @ac AC-39
func TestObservationHistoryAtomicFailure(t *testing.T) {
	t.Run("system-liveness-loop/AC-39", func(t *testing.T) {
		pool := freshPool(t)
		user := seedUser(t, pool)
		host := seedHost(t, pool, user)
		ctx := context.Background()
		svc := NewService(pool, noopEmit, nil).WithMonitoringHistory(true)
		_, err := pool.Exec(ctx, `CREATE FUNCTION reject_observation_history() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected history failure'; END $$; CREATE TRIGGER reject_observation_history BEFORE INSERT ON host_monitoring_history FOR EACH ROW EXECUTE FUNCTION reject_observation_history()`)
		if err != nil {
			t.Fatal(err)
		}
		_, _, changed, err := svc.persistMultiLayer(ctx, host, MultiLayerResult{SSHAttempted: true, SSHOK: true})
		if err == nil || changed {
			t.Fatal("history failure did not roll back state")
		}
		var n int
		if err = pool.QueryRow(ctx, `SELECT count(*) FROM host_liveness WHERE host_id=$1`, host).Scan(&n); err != nil || n != 0 {
			t.Fatal("state survived history failure", n, err)
		}
	})
}

// @spec system-liveness-loop
// @ac AC-38
func TestObservationLivenessReverseSave(t *testing.T) {
	t.Run("system-liveness-loop/AC-38", func(t *testing.T) {
		pool := freshPool(t)
		user := seedUser(t, pool)
		host := seedHost(t, pool, user)
		ctx := context.Background()
		cred := uuid.New()
		_, err := pool.Exec(ctx, `INSERT INTO credentials(id,name,scope,username,auth_method,encrypted_password,created_by) VALUES($1,'observation','system','ops','password',$2,$3)`, cred, []byte{1}, user)
		if err != nil {
			t.Fatal(err)
		}
		one, two := credprotect.New(pool), credprotect.New(pool)
		sel := credprotect.ObservationSelection{HostID: host, CredentialID: cred, Consumer: credprotect.ObservationScheduled}
		old, err := one.CaptureObservation(ctx, sel)
		if err != nil {
			t.Fatal(err)
		}
		newer, err := two.CaptureObservation(ctx, sel)
		if err != nil {
			t.Fatal(err)
		}
		svc := NewService(pool, noopEmit, nil).WithMonitoringHistory(true)
		good := MultiLayerResult{SSHAttempted: true, SSHOK: true, PrivilegeAttempted: true, PrivilegeOK: true}
		if _, _, _, err = svc.saveObservation(ctx, two, newer, good); err != nil {
			t.Fatal(err)
		}
		if _, _, changed, err := svc.saveObservation(ctx, one, old, MultiLayerResult{SSHAttempted: true, SSHOK: true}); err != nil || changed {
			t.Fatal("old refusal applied", err)
		}
		var ok bool
		var n int
		var evaluation string
		if err = pool.QueryRow(ctx, `SELECT privilege_value,privilege_consecutive_successes,privilege_evaluation FROM host_liveness WHERE host_id=$1`, host).Scan(&ok, &n, &evaluation); err != nil || !ok || n != 1 || evaluation != "evaluated" {
			t.Fatal("new privilege lost", ok, n, evaluation, err)
		}
		if _, _, _, err = svc.saveObservation(ctx, two, newer, good); err != nil {
			t.Fatal(err)
		}
		if err = pool.QueryRow(ctx, `SELECT privilege_consecutive_successes FROM host_liveness WHERE host_id=$1`, host).Scan(&n); err != nil || n != 1 {
			t.Fatal("duplicate incremented", n, err)
		}
	})
}

// @spec api-host-connectivity-check
// @ac AC-06
// @spec system-liveness-loop
// @ac AC-38
func TestBannerObservationOriginAtEntry(t *testing.T) {
	t.Run("api-host-connectivity-check/AC-06", func(t *testing.T) {
		t.Run("system-liveness-loop/AC-38", func(t *testing.T) {
			pool := freshPool(t)
			user := seedUser(t, pool)
			host := seedHost(t, pool, user)
			ctx := context.Background()
			svc := NewService(pool, noopEmit, nil).WithProbeFunc(func(ctx context.Context, _ string, _ time.Duration) ProbeResult {
				if _, err := pool.Exec(ctx, `UPDATE hosts SET ip_address='192.0.2.99' WHERE id=$1`, host); err != nil {
					t.Fatal(err)
				}
				return ProbeResult{Reachable: true, BannerSeen: true}
			})
			if _, err := svc.ProbeHost(ctx, host, "192.0.2.10:22"); err != nil {
				t.Fatal(err)
			}
			var n int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM host_liveness WHERE host_id=$1`, host).Scan(&n); err != nil || n != 0 {
				t.Fatal("old endpoint became fresh", n, err)
			}
		})
	})
}

// @spec system-liveness-loop
// @ac AC-37
func TestScheduledProbeKeepsOuterWindow(t *testing.T) {
	t.Run("system-liveness-loop/AC-37", func(t *testing.T) {
		pool := freshPool(t)
		store := credprotect.New(pool)
		user := seedUser(t, pool)
		host := seedHost(t, pool, user)
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			conn, e := listener.Accept()
			if e == nil {
				_, _ = io.WriteString(conn, "SSH-2.0-observation\r\n")
				_ = conn.Close()
			}
		}()
		t.Cleanup(func() { _ = listener.Close(); <-done })
		_, portText, _ := net.SplitHostPort(listener.Addr().String())
		port, _ := strconv.Atoi(portText)
		if _, err = pool.Exec(context.Background(), `UPDATE hosts SET ip_address='127.0.0.1',port=$2 WHERE id=$1`, host, port); err != nil {
			t.Fatal(err)
		}
		called := false
		svc := NewService(pool, noopEmit, nil).WithProtectedPrivilegeProbe(store, func(ctx context.Context, o credprotect.ObservationOrigin, b *credprotect.ReadBudget, timeout time.Duration) PrivilegeObservation {
			called = true
			if b == nil || b.WorkContext() == nil || o.Consumer() != credprotect.ObservationScheduled {
				t.Fatal("lost outer ownership")
			}
			if _, err := b.Window(); err != nil {
				t.Fatal("five-second cap consumed recording reserve", err)
			}
			return PrivilegeObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: "missing_profile"}
		})
		if svc.protectedProbe == nil || svc.observationStore != store {
			t.Fatal("composition lost protected probe")
		}
		if _, _, _, err = svc.probeMultiLayerHost(context.Background(), host, "192.0.2.200", 1); err != nil || !called {
			t.Fatal("real scheduled entry did not use captured endpoint/window", called, err)
		}
	})
}
