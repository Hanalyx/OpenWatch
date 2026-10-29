package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/host"
	"github.com/google/uuid"
)

// @spec api-hosts
// @ac AC-26
// @ac AC-27
func TestAPIHostObservationOriginViews(t *testing.T) {
	t.Run("api-hosts/AC-26", func(t *testing.T) {
		t.Run("api-hosts/AC-27", func(t *testing.T) {
			url, pool := freshAPIServer(t)
			ctx := context.Background()
			host := seedHostForIntel(t, pool)
			credential := uuid.New()
			if _, err := pool.Exec(ctx, `INSERT INTO credentials(id,name,scope,username,auth_method,encrypted_password,is_active,created_by) SELECT $1,'host-view-fixture','system','ops','password',decode('01','hex'),true,created_by FROM hosts WHERE id=$2`, credential, host); err != nil {
				t.Fatal(err)
			}
			store := credprotect.New(pool)
			for _, consumer := range []credprotect.ObservationConsumer{credprotect.ObservationDiscovery, credprotect.ObservationScheduled} {
				origin, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: host, CredentialID: credential, Consumer: consumer})
				if err != nil {
					t.Fatal(err)
				}
				if err = store.WithObservationWrite(ctx, origin, func(w credprotect.ObservationWrite) error {
					keys := []string{"os_release"}
					if consumer == credprotect.ObservationScheduled {
						keys = []string{"ping", "banner", "privilege"}
					}
					updates := map[string]credprotect.FieldObservation{}
					for _, key := range keys {
						updates[key] = credprotect.FieldObservation{Evaluation: credprotect.ObservationEvaluated, Value: json.RawMessage(`true`), ObservedAt: time.Now()}
					}
					merged, err := credprotect.MergeObservations(credprotect.NewObservationState(), w, updates)
					if err != nil {
						return err
					}
					raw, err := json.Marshal(merged.State)
					if err != nil {
						return err
					}
					if consumer == credprotect.ObservationDiscovery {
						if _, err = w.DB().Exec(ctx, `INSERT INTO host_system_info(host_id,os_family,os_version,collected_at,observation_state) VALUES($1,'rocky','9',now(),$2)`, host, raw); err != nil {
							return err
						}
						_, err = w.DB().Exec(ctx, `UPDATE hosts SET os_family='rocky',os_version='9',os_discovered_at=now() WHERE id=$1`, host)
					} else {
						_, err = w.DB().Exec(ctx, `INSERT INTO host_liveness(host_id,reachability_status,monitoring_state,observation_state,privilege_evaluation,privilege_value,privilege_observed_at,privilege_consecutive_successes) VALUES($1,'reachable','online',$2,'evaluated',true,now(),2)`, host, raw)
					}
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			for _, disposition := range []string{"applied", "superseded", "stale_origin"} {
				origin, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: host, CredentialID: credential, Consumer: credprotect.ObservationScheduled})
				if err != nil {
					t.Fatal(err)
				}
				p := origin.Provenance()
				raw, err := json.Marshal(p)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = pool.Exec(ctx, `INSERT INTO host_monitoring_history(host_id,check_time,monitoring_state,privilege_ok,operation_id,observation_generation,observation_origin,observation_disposition,privilege_evaluation) VALUES($1,now(),'online',true,$2,$3,$4,$5,'evaluated')`, host, p.OperationID, p.Generation, raw, disposition); err != nil {
					t.Fatal(err)
				}
			}
			read := func(path string) map[string]any {
				t.Helper()
				req := asRole(t, "GET", url+path, auth.RoleViewer, nil)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatal(path, resp.StatusCode)
				}
				var out map[string]any
				if err = json.NewDecoder(resp.Body).Decode(&out); err != nil {
					t.Fatal(err)
				}
				return out
			}
			check := func(hostRow, live map[string]any, changed bool) {
				t.Helper()
				if !changed && hostRow["os_family"] != "rocky" {
					t.Error("current OS missing", hostRow)
				}
				if changed && hostRow["os_family"] != nil {
					t.Error("stale OS mirror presented as current", hostRow)
				}
				privilege, ok := live["privilege_observation"].(map[string]any)
				if !ok {
					t.Error("privilege attribution missing", live)
					return
				}
				want := "current"
				if changed {
					want = "origin_changed"
				}
				if privilege["origin_status"] != want {
					t.Error("privilege relabeled", privilege)
				}
				if changed && (privilege["value"] != nil || live["monitoring_state"] == "online" || live["privilege_consecutive_successes"] != nil) {
					t.Error("foreign privilege still healthy", live)
				}
				if !changed && privilege["value"] != true {
					t.Error("current privilege hidden", privilege)
				}
			}
			for step := 0; step < 2; step++ {
				detail := read("/api/v1/hosts/" + host.String())
				check(detail["host"].(map[string]any), detail["liveness"].(map[string]any), step == 1)
				list := read("/api/v1/hosts")
				found := false
				for _, entry := range list["hosts"].([]any) {
					item := entry.(map[string]any)
					if item["id"] == host.String() {
						found = true
						check(item, item["liveness"].(map[string]any), step == 1)
					}
				}
				if !found {
					t.Fatal("host missing from list")
				}
				history := read("/api/v1/hosts/" + host.String() + "/monitoring/history")
				for _, entry := range history["entries"].([]any) {
					row := entry.(map[string]any)
					if row["disposition"] == nil || row["operation_id"] == nil || row["generation"] == nil {
						t.Error("history omitted disposition/provenance", row)
					}
					if step == 1 {
						p, ok := row["privilege_observation"].(map[string]any)
						if !ok || p["origin_status"] != "origin_changed" {
							t.Error("history omitted changed origin", row)
						}
					}
				}
				if _, err := pool.Exec(ctx, `UPDATE credentials SET username='changed' WHERE id=$1`, credential); err != nil {
					t.Fatal(err)
				}
			}
		})
	})
}

// @spec api-hosts
// @ac AC-26
func TestHostLivenessAssemblyRejectsCrossSnapshotOrigin(t *testing.T) {
	t.Run("api-hosts/AC-26", func(t *testing.T) {
		for _, edit := range []string{"endpoint", "aba"} {
			t.Run(edit, func(t *testing.T) {
				_, pool := freshAPIServer(t)
				ctx := context.Background()
				id := seedHostForIntel(t, pool)
				credential := uuid.New()
				if _, err := pool.Exec(ctx, `INSERT INTO credentials(id,name,scope,username,auth_method,encrypted_password,is_active,created_by) SELECT $1,'assembly-fixture','system','ops','password',decode('01','hex'),true,created_by FROM hosts WHERE id=$2`, credential, id); err != nil {
					t.Fatal(err)
				}
				hosts := host.NewService(pool)
				before, err := hosts.GetByID(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = pool.Exec(ctx, `UPDATE hosts SET port=port+1 WHERE id=$1`, id); err != nil {
					t.Fatal(err)
				}
				if edit == "aba" {
					if _, err = pool.Exec(ctx, `UPDATE hosts SET port=port-1 WHERE id=$1`, id); err != nil {
						t.Fatal(err)
					}
				}
				store := credprotect.New(pool)
				origin, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: id, CredentialID: credential, Consumer: credprotect.ObservationScheduled})
				if err != nil {
					t.Fatal(err)
				}
				if err = store.WithObservationWrite(ctx, origin, func(w credprotect.ObservationWrite) error {
					updates := map[string]credprotect.FieldObservation{}
					for _, key := range []string{"ping", "banner", "privilege"} {
						updates[key] = credprotect.FieldObservation{Evaluation: credprotect.ObservationEvaluated, Value: json.RawMessage(`true`), ObservedAt: time.Now()}
					}
					merged, err := credprotect.MergeObservations(credprotect.NewObservationState(), w, updates)
					if err != nil {
						return err
					}
					raw, err := json.Marshal(merged.State)
					if err != nil {
						return err
					}
					_, err = w.DB().Exec(ctx, `INSERT INTO host_liveness(host_id,reachability_status,monitoring_state,observation_state,privilege_evaluation,privilege_value,privilege_observed_at) VALUES($1,'reachable','online',$2,'evaluated',true,now())`, id, raw)
					return err
				}); err != nil {
					t.Fatal(err)
				}
				live, err := loadHostLiveness(ctx, pool, id)
				if err != nil || live == nil {
					t.Fatal("new observation missing", err)
				}
				mixed := hostListItem(before, live, time.Time{}, nil, uuid.Nil, "")
				if mixed.Liveness != nil {
					t.Fatal("new endpoint observation was attached to older host snapshot")
				}
				current, err := hosts.GetByID(ctx, id)
				if err != nil {
					t.Fatal(err)
				}
				control := hostListItem(current, live, time.Time{}, nil, uuid.Nil, "")
				if control.Liveness == nil || control.Liveness.PrivilegeObservation == nil || control.Liveness.PrivilegeObservation.Value == nil || !*control.Liveness.PrivilegeObservation.Value {
					t.Fatal("matching host observation hidden")
				}
			})
		}
	})
}
