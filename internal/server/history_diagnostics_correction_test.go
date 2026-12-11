package server

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/liveness"
	"github.com/google/uuid"
)

// @spec api-hosts
// @ac AC-27
// @spec system-liveness-loop
// @ac AC-35
// @ac AC-39
func TestHistoryAPIKeepsProbeDiagnostics(t *testing.T) {
	t.Run("api-hosts/AC-27", func(t *testing.T) {
		t.Run("system-liveness-loop/AC-35", func(t *testing.T) {
			t.Run("system-liveness-loop/AC-39", func(t *testing.T) {
				for _, mode := range []string{"slot-refusal", "network-failure"} {
					t.Run(mode, func(t *testing.T) {
						url, pool := freshAPIServer(t)
						ctx := context.Background()
						host := seedHostForIntel(t, pool)
						listener, err := net.Listen("tcp", "127.0.0.1:0")
						if err != nil {
							t.Fatal(err)
						}
						peerDone := make(chan struct{})
						go func() {
							defer close(peerDone)
							conn, e := listener.Accept()
							if e != nil {
								return
							}
							defer conn.Close()
							time.Sleep(30 * time.Millisecond)
							if mode == "slot-refusal" {
								_, _ = io.WriteString(conn, "SSH-2.0-history-fixture\r\n")
							}
						}()
						t.Cleanup(func() { _ = listener.Close(); <-peerDone })
						if _, err = pool.Exec(ctx, `UPDATE hosts SET ip_address='127.0.0.1',port=$2 WHERE id=$1`, host, listener.Addr().(*net.TCPAddr).Port); err != nil {
							t.Fatal(err)
						}
						if _, err = pool.Exec(ctx, `INSERT INTO credentials(id,name,scope,scope_id,username,auth_method,encrypted_password,is_active,created_by) SELECT $1,'history-fixture','host',id,'ops','password',decode('01','hex'),true,created_by FROM hosts WHERE id=$2`, uuid.New(), host); err != nil {
							t.Fatal(err)
						}
						svc := liveness.NewService(pool, func(context.Context, audit.Code, audit.Event) {}, nil).WithMonitoringHistory(true).WithProtectedPrivilegeProbe(credprotect.New(pool), func(context.Context, credprotect.ObservationOrigin, *credprotect.ReadBudget, time.Duration) liveness.PrivilegeObservation {
							return liveness.PrivilegeObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: "slot_busy", Err: credprotect.ErrSlotBusy}
						})
						run, cancel := context.WithCancel(ctx)
						done := make(chan struct{})
						go func() { defer close(done); svc.Run(run) }()
						t.Cleanup(func() { cancel(); <-done })
						deadline := time.Now().Add(5 * time.Second)
						for {
							var n int
							if err = pool.QueryRow(ctx, `SELECT count(*) FROM host_monitoring_history WHERE host_id=$1`, host).Scan(&n); err != nil {
								t.Fatal(err)
							}
							if n > 0 {
								break
							}
							if time.Now().After(deadline) {
								t.Fatal("actual scheduled probe did not record history")
							}
							time.Sleep(10 * time.Millisecond)
						}
						cancel()
						<-done
						req := asRole(t, "GET", url+"/api/v1/hosts/"+host.String()+"/monitoring/history", auth.RoleViewer, nil)
						resp, err := http.DefaultClient.Do(req)
						if err != nil {
							t.Fatal(err)
						}
						defer resp.Body.Close()
						if resp.StatusCode != 200 {
							t.Fatal(resp.StatusCode)
						}
						var body struct {
							Entries []map[string]any `json:"entries"`
						}
						if err = json.NewDecoder(resp.Body).Decode(&body); err != nil {
							t.Fatal(err)
						}
						if len(body.Entries) != 1 {
							t.Fatal("unexpected history count", len(body.Entries))
						}
						row := body.Entries[0]
						ms, ok := row["response_time_ms"].(float64)
						if !ok || ms < 10 {
							t.Error("history omitted measured response time", row)
						}
						if row["privilege_ok"] != nil || row["disposition"] != "applied" {
							t.Error("skipped privilege became an outcome", row)
						}
						observation, ok := row["privilege_observation"].(map[string]any)
						if !ok || observation["evaluation"] != "not_evaluated" || observation["value"] != nil {
							t.Error("refusal observation lost", row)
						}
						if mode == "slot-refusal" {
							if observation["reason"] != "slot_busy" || row["failed_layer"] != nil {
								t.Error("API lost typed refusal or invented failure", row)
							}
						} else if row["failed_layer"] != "ssh" || row["ssh_ok"] != false || row["error_type"] == nil || row["error_type"] == "" || row["error_message"] == nil {
							t.Error("API lost actual network failure", row)
						}
					})
				}
			})
		})
	})
}
