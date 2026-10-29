package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
)

// @spec api-host-system-info
// @ac AC-07
// @spec api-os-intelligence
// @ac AC-12
func TestAPIObservationMasksLaterAccountEdit(t *testing.T) {
	t.Run("api-host-system-info/AC-07", func(t *testing.T) {
		t.Run("api-os-intelligence/AC-12", func(t *testing.T) {
			url, pool := freshAPIServer(t)
			ctx := context.Background()
			host := seedHostForIntel(t, pool)
			credential := uuid.New()
			if _, err := pool.Exec(ctx, `INSERT INTO credentials(id,name,scope,username,auth_method,encrypted_password,is_active,created_by) SELECT $1,'view-fixture','system','ops','password',decode('01','hex'),true,created_by FROM hosts WHERE id=$2`, credential, host); err != nil {
				t.Fatal(err)
			}
			store := credprotect.New(pool)
			for _, consumer := range []credprotect.ObservationConsumer{credprotect.ObservationDiscovery, credprotect.ObservationCollector} {
				origin, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: host, CredentialID: credential, Consumer: consumer})
				if err != nil {
					t.Fatal(err)
				}
				if err = store.WithObservationWrite(ctx, origin, func(w credprotect.ObservationWrite) error {
					field := "os_release"
					if consumer == credprotect.ObservationCollector {
						field = "packages"
					}
					merged, err := credprotect.MergeObservations(credprotect.NewObservationState(), w, map[string]credprotect.FieldObservation{field: {Evaluation: credprotect.ObservationEvaluated, Value: json.RawMessage(`{"fixture":"1"}`), ObservedAt: time.Now()}})
					if err != nil {
						return err
					}
					raw, err := json.Marshal(merged.State)
					if err != nil {
						return err
					}
					if consumer == credprotect.ObservationDiscovery {
						_, err = w.DB().Exec(ctx, `INSERT INTO host_system_info(host_id,os_family,os_version,collected_at,observation_state) VALUES($1,'rocky','9',now(),$2)`, host, raw)
					} else {
						_, err = w.DB().Exec(ctx, `INSERT INTO host_intelligence_state(host_id,snapshot,collected_at,observation_state) VALUES($1,'{"packages":{"fixture":"1"}}',now(),$2)`, host, raw)
					}
					return err
				}); err != nil {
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
					t.Fatal("read failed", resp.StatusCode)
				}
				var out map[string]any
				if err = json.NewDecoder(resp.Body).Decode(&out); err != nil {
					t.Fatal(err)
				}
				return out
			}
			paths := []string{"/api/v1/hosts/" + host.String() + "/system-info", "/api/v1/intelligence/state/" + host.String()}
			for step := 0; step < 2; step++ {
				for i, path := range paths {
					body := read(path)
					field := "os_release"
					if i == 1 {
						field = "packages"
					}
					if step == 0 {
						if i == 0 && body["os_family"] != "rocky" {
							t.Error("current OS hidden", body)
						}
						if i == 1 && body["snapshot"].(map[string]any)["packages"] == nil {
							t.Error("current packages hidden", body)
						}
					} else {
						if i == 0 && body["os_family"] != nil {
							t.Error("old-account OS presented as current", body)
						}
						if i == 1 && body["snapshot"].(map[string]any)["packages"] != nil {
							t.Error("old-account packages presented as current", body)
						}
					}
					attempts, ok := body["observation_attempts"].(map[string]any)
					if !ok {
						t.Error("read omitted provenance", body)
						continue
					}
					entry, ok := attempts[field].(map[string]any)
					if !ok {
						t.Error("read omitted field attribution", attempts)
						continue
					}
					want := "current"
					if step == 1 {
						want = "origin_changed"
					}
					if entry["origin_status"] != want || entry["observed_at"] == nil {
						t.Error("wrong provenance or lost historical age", entry)
					}
				}
				if _, err := pool.Exec(ctx, `UPDATE credentials SET username='changed' WHERE id=$1`, credential); err != nil {
					t.Fatal(err)
				}
			}
		})
	})
}

// @spec api-host-system-info
// @ac AC-07
// @spec api-os-intelligence
// @ac AC-12
// @spec api-hosts
// @ac AC-26
func TestAPILegacyObservationsRemainUnknown(t *testing.T) {
	t.Run("api-host-system-info/AC-07", func(t *testing.T) {
		t.Run("api-os-intelligence/AC-12", func(t *testing.T) {
			t.Run("api-hosts/AC-26", func(t *testing.T) {
				url, pool := freshAPIServer(t)
				ctx := context.Background()
				id := seedHostForIntel(t, pool)
				for _, stmt := range []string{
					`UPDATE hosts SET os_family='rocky',os_version='9',os_discovered_at=now() WHERE id=$1`,
					`INSERT INTO host_system_info(host_id,os_family,os_version,collected_at,category_freshness) VALUES($1,'rocky','9',now(),'{"os_release":{"status":"fresh"}}')`,
					`INSERT INTO host_intelligence_state(host_id,snapshot,collected_at,category_freshness) VALUES($1,'{"packages":{"legacy":"1"}}',now(),'{"packages":{"status":"fresh"}}')`,
					`INSERT INTO host_liveness(host_id,reachability_status,monitoring_state,privilege_consecutive_successes) VALUES($1,'reachable','online',5)`,
				} {
					if _, err := dbtest.PolicyExec(ctx, pool, id, stmt, id); err != nil {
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
					if resp.StatusCode != 200 {
						t.Fatal(path, resp.StatusCode)
					}
					var out map[string]any
					if err = json.NewDecoder(resp.Body).Decode(&out); err != nil {
						t.Fatal(err)
					}
					return out
				}
				system := read("/api/v1/hosts/" + id.String() + "/system-info")
				if system["os_family"] != nil || system["os_version"] != nil {
					t.Error("legacy system facts presented as current", system)
				}
				intel := read("/api/v1/intelligence/state/" + id.String())
				if intel["snapshot"].(map[string]any)["packages"] != nil {
					t.Error("legacy intelligence presented as current", intel)
				}
				for _, item := range []struct {
					body     map[string]any
					category string
				}{{system, "os_release"}, {intel, "packages"}} {
					entry := item.body["category_freshness"].(map[string]any)[item.category].(map[string]any)
					if entry["status"] == "fresh" || entry["reason"] != "unknown" {
						t.Error("legacy freshness survived", entry)
					}
					if attempts, ok := item.body["observation_attempts"].(map[string]any); !ok || len(attempts) != 0 {
						t.Error("legacy row gained provenance", item.body)
					}
				}
				check := func(h, live map[string]any) {
					t.Helper()
					if h["os_family"] != nil {
						t.Error("legacy OS mirror survived", h)
					}
					p := live["privilege_observation"].(map[string]any)
					if p["evaluation"] != "unknown" || p["value"] != nil || live["monitoring_state"] != "unknown" || live["reachability_status"] != "unknown" || live["privilege_consecutive_successes"] != nil {
						t.Error("legacy liveness gained confidence", live)
					}
				}
				detail := read("/api/v1/hosts/" + id.String())
				check(detail["host"].(map[string]any), detail["liveness"].(map[string]any))
				found := false
				for _, v := range read("/api/v1/hosts")["hosts"].([]any) {
					h := v.(map[string]any)
					if h["id"] == id.String() {
						found = true
						check(h, h["liveness"].(map[string]any))
					}
				}
				if !found {
					t.Fatal("legacy host disappeared")
				}
			})
		})
	})
}
