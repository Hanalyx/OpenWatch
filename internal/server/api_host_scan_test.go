// @spec api-host-scan
//
// AC traceability (DSN-gated like every api_*_test in this package):
//
//	AC-01  TestHostScan_Returns202_AndRecordsRun
//	AC-02  TestHostScan_WorkerClaimsAndTerminates
//	AC-03  TestHostScan_UnknownHost404_NoSideEffects
//	AC-04  TestHostScan_MissingIdempotencyKey400
//	AC-05  TestHostScan_RBAC_ViewerAndAnonymousRejected
//	AC-06  TestHostScan_ActiveRun409_NoSecondJob
//	AC-07  TestHostScan_EmitsScanQueuedAudit
package server

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/scanruns"
)

// decodeObject reads a JSON object body; anything else fails the test
// without quoting what the server sent.
func decodeObject(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("status %d: body is not a JSON object", resp.StatusCode)
	}
	return m
}

func postScan(t *testing.T, url string, role auth.RoleID, hostID string, withKey bool) *http.Response {
	t.Helper()
	req := asRole(t, "POST", url+"/api/v1/hosts/"+hostID+"/scans", role, nil)
	if withKey {
		req.Header.Set("Idempotency-Key", "scan-"+uuid.NewString())
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("POST scans: %v", err)
	}
	return resp
}

// @ac AC-01
func TestHostScan_Returns202_AndRecordsRun(t *testing.T) {
	t.Run("api-host-scan/AC-01", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		hostID := seedHostForIntel(t, pool)

		before := time.Now().Add(-time.Second)
		resp := postScan(t, url, auth.RoleOpsLead, hostID.String(), true)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", resp.StatusCode)
		}
		var body struct {
			ScanID   uuid.UUID `json:"scan_id"`
			Status   string    `json:"status"`
			QueuedAt time.Time `json:"queued_at"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body.Status != "queued" {
			t.Errorf("status field is not queued")
		}
		if body.ScanID == uuid.Nil {
			t.Fatalf("scan_id is absent")
		}
		if body.QueuedAt.Before(before) || body.QueuedAt.After(time.Now().Add(time.Second)) {
			t.Errorf("queued_at is not the time of the request")
		}

		run, err := scanruns.Get(context.Background(), pool, body.ScanID)
		if err != nil {
			t.Fatalf("scan_runs row missing: %v", err)
		}
		if run.TriggerSource != scanruns.TriggerOnDemand {
			t.Errorf("trigger = %s, want on_demand", run.TriggerSource)
		}
		if run.RequestedBy == nil || *run.RequestedBy != roleUserIDs[auth.RoleOpsLead] {
			t.Errorf("requested_by = %v, want operator %s", run.RequestedBy, roleUserIDs[auth.RoleOpsLead])
		}
		if run.HostID != hostID {
			t.Errorf("host_id is not the requested host")
		}
		if run.Status != scanruns.StatusQueued {
			t.Errorf("scan_runs.status is not queued")
		}
		if n := runsForHost(t, pool, hostID); n != 1 {
			t.Errorf("scan_runs rows for host = %d, want 1", n)
		}

		// The queue job exists under the SAME id (C-01), for this host.
		jobCount := countRows(t, pool, "job by id",
			`SELECT count(*) FROM job_queue WHERE id = $1 AND job_type = 'scan' AND payload->>'host_id' = $2`,
			body.ScanID, hostID.String())
		if jobCount != 1 {
			t.Errorf("job_queue rows for scan id = %d, want 1", jobCount)
		}
	})
}

// @ac AC-02
func TestHostScan_WorkerClaimsAndTerminates(t *testing.T) {
	t.Run("api-host-scan/AC-02", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		hostID := seedHostForIntel(t, pool)

		resp := postScan(t, url, auth.RoleOpsLead, hostID.String(), true)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", resp.StatusCode)
		}
		var body struct {
			ScanID uuid.UUID `json:"scan_id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)

		// The harness worker has no live Kensa wiring, so the run must
		// reach FAILED (never stuck queued/running) — proving the HMAC
		// verified, the job was claimed, and the logbook pairing held.
		deadline := time.Now().Add(10 * time.Second)
		for {
			run, err := scanruns.Get(context.Background(), pool, body.ScanID)
			if err == nil && (run.Status == scanruns.StatusFailed || run.Status == scanruns.StatusCompleted) {
				if run.FailureReason == "hmac_rejected" {
					t.Fatalf("worker rejected the HMAC — endpoint key derivation diverged from the worker's")
				}
				if run.Status != scanruns.StatusFailed || run.FailureReason != "no_credential" {
					t.Fatalf("terminal run is not failed with failure_reason no_credential")
				}
				break
			}
			if time.Now().After(deadline) {
				status := "<missing>"
				if err == nil {
					status = string(run.Status)
				}
				t.Fatalf("run never reached a terminal status (last=%s) — worker did not claim/process the job", status)
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
}

// @ac AC-03
func TestHostScan_UnknownHost404_NoSideEffects(t *testing.T) {
	t.Run("api-host-scan/AC-03", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		ghost := uuid.Must(uuid.NewV7())

		resp := postScan(t, url, auth.RoleOpsLead, ghost.String(), true)
		defer resp.Body.Close()
		wantErrorEnvelope(t, resp.StatusCode, decodeObject(t, resp), http.StatusNotFound,
			"hosts.not_found", "client", notRetryable)

		var runs, jobs int
		_ = pool.QueryRow(context.Background(),
			`SELECT count(*) FROM scan_runs WHERE host_id = $1`, ghost).Scan(&runs)
		_ = pool.QueryRow(context.Background(),
			`SELECT count(*) FROM job_queue WHERE job_type = 'scan'`).Scan(&jobs)
		if runs != 0 || jobs != 0 {
			t.Errorf("side effects for unknown host: runs=%d jobs=%d", runs, jobs)
		}
	})
}

// @ac AC-04
func TestHostScan_MissingIdempotencyKey400(t *testing.T) {
	t.Run("api-host-scan/AC-04", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		hostID := seedHostForIntel(t, pool)

		resp := postScan(t, url, auth.RoleOpsLead, hostID.String(), false)
		defer resp.Body.Close()
		wantErrorEnvelope(t, resp.StatusCode, decodeObject(t, resp), http.StatusBadRequest,
			"request.missing_parameter", "client", notRetryable)
		if n := allScanJobs(t, pool); n != 0 {
			t.Errorf("scan jobs = %d, want 0", n)
		}
	})
}

// @ac AC-05
func TestHostScan_RBAC_ViewerAndAnonymousRejected(t *testing.T) {
	t.Run("api-host-scan/AC-05", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		hostID := seedHostForIntel(t, pool)

		// Viewer: host:read only -> 403.
		resp := postScan(t, url, auth.RoleViewer, hostID.String(), true)
		detail := wantErrorEnvelope(t, resp.StatusCode, decodeObject(t, resp), http.StatusForbidden,
			"authz.permission_denied", "policy", notRetryable)
		resp.Body.Close()
		if p, ok := detail["required_permission"].(string); !ok || p != "host:write" {
			t.Errorf("viewer: error.detail.required_permission is %s and not host:write", jsonType(detail["required_permission"]))
		}

		// Anonymous: no session cookie at all.
		req, _ := http.NewRequest("POST", url+"/api/v1/hosts/"+hostID.String()+"/scans", nil)
		req.Header.Set("Idempotency-Key", "scan-anon")
		anonResp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("anon POST: %v", err)
		}
		wantErrorEnvelope(t, anonResp.StatusCode, decodeObject(t, anonResp), http.StatusUnauthorized,
			"auth.required", "client", notRetryable)
		anonResp.Body.Close()

		var runs int
		_ = pool.QueryRow(context.Background(),
			`SELECT count(*) FROM scan_runs WHERE host_id = $1`, hostID).Scan(&runs)
		if runs != 0 {
			t.Errorf("denied callers created %d scan_runs rows", runs)
		}
		if n := allScanJobs(t, pool); n != 0 {
			t.Errorf("denied callers created %d scan jobs", n)
		}
	})
}

// @ac AC-06
func TestHostScan_ActiveRun409_NoSecondJob(t *testing.T) {
	t.Run("api-host-scan/AC-06", func(t *testing.T) {
		for _, tc := range []struct {
			name, trigger, queuedAt string
			// other is a newer queued run the 409 must not name; "" for none.
			otherTrigger, otherQueuedAt string
			rows                        int
		}{
			{"running_only", "scheduled", "2026-12-09T08:00:00Z", "", "", 1},
			{"queued_and_running", "on_demand", "2026-12-09T08:30:00Z", "scheduled", "2026-12-09T09:00:00Z", 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				url, pool := stoppedWorkerServer(t)
				hostID := seedHostForIntel(t, pool)
				existing := seedActiveRun(t, pool, hostID, tc.trigger, "running", tc.queuedAt)
				if tc.otherTrigger != "" {
					_ = seedActiveRun(t, pool, hostID, tc.otherTrigger, "queued", tc.otherQueuedAt)
				}
				wantQueuedAt, _ := time.Parse(time.RFC3339, tc.queuedAt)

				resp := postScan(t, url, auth.RoleOpsLead, hostID.String(), true)
				defer resp.Body.Close()
				retryable := true
				detail := wantErrorEnvelope(t, resp.StatusCode, decodeObject(t, resp), http.StatusConflict,
					"conflict.scan_active", "client", &retryable)
				if detail == nil {
					t.Fatalf("error.detail is absent")
				}
				if s, ok := detail["scan_id"].(string); !ok || s != existing.String() {
					t.Errorf("error.detail.scan_id is %s and not the running run's id", jsonType(detail["scan_id"]))
				}
				if s, ok := detail["status"].(string); !ok || s != "running" {
					t.Errorf("error.detail.status is %s and not running", jsonType(detail["status"]))
				}
				if s, ok := detail["queued_at"].(string); !ok {
					t.Errorf("error.detail.queued_at is %s, want a string", jsonType(detail["queued_at"]))
				} else if ts, err := time.Parse(time.RFC3339Nano, s); err != nil || !ts.Equal(wantQueuedAt) {
					t.Errorf("error.detail.queued_at is not the running run's queued_at")
				}
				if n := runsForHost(t, pool, hostID); n != tc.rows {
					t.Errorf("scan_runs rows for host = %d, want %d", n, tc.rows)
				}
				if n := countRows(t, pool, "running run",
					`SELECT count(*) FROM scan_runs WHERE id = $1 AND status = 'running'`, existing); n != 1 {
					t.Errorf("the running run is not still running")
				}
				if n := allScanJobs(t, pool); n != 0 {
					t.Errorf("409 path enqueued %d jobs; want 0", n)
				}
			})
		}
	})
}

// @ac AC-07
func TestHostScan_EmitsScanQueuedAudit(t *testing.T) {
	t.Run("api-host-scan/AC-07", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		hostID := seedHostForIntel(t, pool)

		resp := postScan(t, url, auth.RoleOpsLead, hostID.String(), true)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusAccepted {
			t.Fatalf("status = %d, want 202", resp.StatusCode)
		}
		var body struct {
			ScanID uuid.UUID `json:"scan_id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&body)

		// The writer is batched: read a settled count, so a second event
		// would be seen, not just the first.
		n := settledAuditCount(t, pool, `
			SELECT count(*) FROM audit_events
			WHERE action = 'scan.queued'
			  AND detail->>'scan_id' = $1
			  AND detail->>'host_id' = $2
			  AND detail->>'trigger' = 'on_demand'
			  AND actor_id = $3
			  AND detail->>'requested_by' = $3`,
			body.ScanID.String(), hostID.String(),
			roleUserIDs[auth.RoleOpsLead].String())
		if n != 1 {
			t.Errorf("scan.queued events with the promised actor and detail = %d, want 1", n)
		}
		if all := settledAuditCount(t, pool,
			`SELECT count(*) FROM audit_events WHERE action = 'scan.queued'`); all != 1 {
			t.Errorf("scan.queued events in total = %d, want 1", all)
		}
	})
}
