package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/google/uuid"
)

// @spec api-scans
// @ac AC-09
func TestProtectedScanDetailSafeSummary(t *testing.T) {
	t.Run("api-scans/AC-09", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		host := seedHostForIntel(t, pool)
		for _, mode := range []string{"failed", "completed", "legacy", "untrusted-reason"} {
			t.Run(mode, func(t *testing.T) {
				id := uuid.New()
				status, reason := "failed", "policy_refused"
				var diagnostic any = `{"version":1,"commands":3,"attempts":2,"password_writes":1,"supported":2,"unsupported":1,"reason":"policy_refused","origin":{"username":"fixture-private-identity"},"ledger":[{"command":"fixture-private-command","stdout":"fixture-private-output","submission":"fixture-private-submission"}]}`
				var pass, fail, skipped, errored any
				if mode == "completed" {
					status = "completed"
					reason = ""
					pass, fail, skipped, errored = 3, 1, 0, 0
				}
				if mode == "legacy" {
					diagnostic = nil
				}
				if mode == "untrusted-reason" {
					reason = "fixture-private-reason"
					diagnostic = `{"version":1,"reason":"fixture-private-reason"}`
				}
				if _, e := pool.Exec(context.Background(), `INSERT INTO scan_runs(id,host_id,trigger_source,status,queued_at,finished_at,policy_version,rules_pass,rules_fail,rules_skipped,rules_error,failure_reason,protected_read) VALUES($1,$2,'scheduled',$3,$4,$4,'fixture-policy',$5,$6,$7,$8,NULLIF($9,''),$10::jsonb)`, id, host, status, time.Now().UTC(), pass, fail, skipped, errored, reason, diagnostic); e != nil {
					t.Fatal(e)
				}
				target := url + "/api/v1/scans/" + id.String()
				response := doReq(t, asRole(t, http.MethodGet, target, auth.RoleViewer, nil))
				defer response.Body.Close()
				raw, e := io.ReadAll(response.Body)
				if e != nil {
					t.Fatal(e)
				}
				if response.StatusCode != 200 || strings.Contains(string(raw), "fixture-private-") {
					t.Fatalf("unsafe scan detail status=%d body=%s", response.StatusCode, raw)
				}
				var body struct {
					Scan    map[string]json.RawMessage `json:"scan"`
					Results []any                      `json:"results"`
				}
				if e = json.Unmarshal(raw, &body); e != nil {
					t.Fatal(e)
				}
				for _, field := range []string{"scan_id", "host_id", "status", "trigger_source", "queued_at", "policy_version", "rules_pass", "rules_fail", "rules_skipped", "rules_error", "ip_address"} {
					if _, ok := body.Scan[field]; !ok {
						t.Fatalf("existing field lost: %s", field)
					}
				}
				if string(body.Scan["status"]) != `"`+status+`"` {
					t.Fatal("status changed")
				}
				summary, present := body.Scan["protected_read"]
				if mode == "legacy" {
					if present && string(summary) != "null" {
						t.Fatal("legacy absence became known coverage")
					}
					return
				}
				if !present {
					t.Fatal("protected diagnostic summary absent")
				}
				var read map[string]any
				if e = json.Unmarshal(summary, &read); e != nil {
					t.Fatal(e)
				}
				coverage := "unavailable"
				if mode == "completed" {
					coverage = "complete"
				}
				if read["version"] != float64(1) || read["coverage"] != coverage {
					t.Fatalf("wrong summary: %s", summary)
				}
				if mode == "failed" && (read["commands"] != float64(3) || read["attempts"] != float64(2) || read["password_writes"] != float64(1) || read["reason"] != "policy_refused") {
					t.Fatalf("stored counts/reason lost: %s", summary)
				}
				allowed := map[string]bool{"version": true, "coverage": true, "reason": true, "commands": true, "attempts": true, "password_writes": true, "supported": true, "unsupported": true}
				for key := range read {
					if !allowed[key] {
						t.Fatalf("private diagnostic exposed: %s", key)
					}
				}
				anonymous := doGet(t, target)
				_ = anonymous.Body.Close()
				if anonymous.StatusCode != 401 && anonymous.StatusCode != 403 {
					t.Fatalf("anonymous detail status=%d", anonymous.StatusCode)
				}
			})
		}
	})
}
