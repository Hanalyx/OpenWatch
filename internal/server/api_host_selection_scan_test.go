// @spec api-host-selection-scan
//
// POST /api/v1/hosts:scan (postHostsScan). DSN-gated like every api_*_test
// in this package. Failure messages give the status, the field and the JSON
// type found, never a value the server sent.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/license"
)

// selCaller is who sends a selection: a fixture session or an owk_ token.
type selCaller struct {
	role   auth.RoleID // session caller when set
	bearer string      // API-token caller when set
}

// selectionRequest builds POST /api/v1/hosts:scan with raw body bytes.
// key "" sends no Idempotency-Key; corr "" sends no X-Correlation-Id.
func selectionRequest(t *testing.T, url string, c selCaller, key string, raw []byte, corr string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("POST", url+"/api/v1/hosts:scan", bytes.NewReader(raw))
	if err != nil {
		t.Fatalf("building %s failed", requestRoute("POST", url+"/api/v1/hosts:scan"))
	}
	req.Header.Set("Content-Type", "application/json")
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	if corr != "" {
		req.Header.Set("X-Correlation-Id", corr)
	}
	switch {
	case c.role != "":
		cookie, ok := roleCookies[c.role]
		if !ok {
			t.Fatalf("no fixture session for role %q", c.role)
		}
		req.AddCookie(cookie)
	case c.bearer != "":
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	return req
}

// selectionBody is the compact JSON body {"host_ids":[...]}.
func selectionBody(t *testing.T, ids ...uuid.UUID) []byte {
	t.Helper()
	s := make([]string, len(ids))
	for i, id := range ids {
		s[i] = id.String()
	}
	b, err := json.Marshal(map[string]any{"host_ids": s})
	if err != nil {
		t.Fatalf("marshal body: %v", err)
	}
	return b
}

// sendSelection sends the request and returns the status and the decoded
// JSON object body. A body that is not a JSON object fails the test.
func sendSelection(t *testing.T, req *http.Request) (int, map[string]any, http.Header) {
	t.Helper()
	resp := doReq(t, req)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("POST /api/v1/hosts:scan: reading the body failed (status %d)", resp.StatusCode)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("POST /api/v1/hosts:scan: status %d, body is not a JSON object", resp.StatusCode)
	}
	return resp.StatusCode, m, resp.Header
}

// selResult is one checked entry of results.
type selResult struct {
	hostID   uuid.UUID
	outcome  string
	scanID   uuid.UUID // uuid.Nil when absent
	status   string
	queuedAt time.Time
	keys     []string
}

// selectionResults checks the 207 shape: results is an array of objects,
// each with a UUID host_id and an outcome from the enum; scan_id, status
// and queued_at, when present, have their declared types and enums.
func selectionResults(t *testing.T, body map[string]any) []selResult {
	t.Helper()
	arr, ok := body["results"].([]any)
	if !ok {
		t.Fatalf("results is %s, want an array", jsonType(body["results"]))
	}
	out := make([]selResult, 0, len(arr))
	for i, el := range arr {
		m, ok := el.(map[string]any)
		if !ok {
			t.Fatalf("results[%d] is %s, want an object", i, jsonType(el))
		}
		var r selResult
		for k := range m {
			r.keys = append(r.keys, k)
		}
		sort.Strings(r.keys)
		r.hostID = uuid.MustParse(responseID(t, fmt.Sprintf("results[%d]", i), m, "host_id"))
		oc, ok := m["outcome"].(string)
		if !ok {
			t.Fatalf("results[%d].outcome is %s, want a string", i, jsonType(m["outcome"]))
		}
		switch oc {
		case "queued", "already_active", "not_found":
		default:
			t.Fatalf("results[%d].outcome is outside the enum", i)
		}
		r.outcome = oc
		if s := responseIDIfPresent(t, fmt.Sprintf("results[%d]", i), m, "scan_id"); s != "" {
			r.scanID = uuid.MustParse(s)
		}
		if v, present := m["status"]; present {
			st, ok := v.(string)
			if !ok || (st != "queued" && st != "running") {
				t.Fatalf("results[%d].status is %s or outside the enum", i, jsonType(v))
			}
			r.status = st
		}
		if v, present := m["queued_at"]; present {
			s, ok := v.(string)
			if !ok {
				t.Fatalf("results[%d].queued_at is %s, want a string", i, jsonType(v))
			}
			ts, err := time.Parse(time.RFC3339Nano, s)
			if err != nil {
				t.Fatalf("results[%d].queued_at is not an RFC 3339 date-time", i)
			}
			r.queuedAt = ts
		}
		out = append(out, r)
	}
	return out
}

// jsonType names the JSON type of a decoded value, for failure messages.
func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return "null or absent"
	case string:
		return "a string"
	case float64:
		return "a number"
	case bool:
		return "a boolean"
	case []any:
		return "an array"
	case map[string]any:
		return "an object"
	}
	return fmt.Sprintf("%T", v)
}

// wantErrorEnvelope checks status, error.code, error.fault and
// error.retryable, and returns error.detail (nil when absent).
func wantErrorEnvelope(t *testing.T, status int, body map[string]any, wantStatus int, code, fault string, retryable *bool) map[string]any {
	t.Helper()
	if status != wantStatus {
		t.Fatalf("status = %d, want %d", status, wantStatus)
	}
	e, ok := body["error"].(map[string]any)
	if !ok {
		t.Fatalf("error is %s, want an object", jsonType(body["error"]))
	}
	if c, ok := e["code"].(string); !ok || c != code {
		t.Errorf("error.code is %s and not %s", jsonType(e["code"]), code)
	}
	if f, ok := e["fault"].(string); !ok || f != fault {
		t.Errorf("error.fault is %s and not %s", jsonType(e["fault"]), fault)
	}
	if retryable != nil {
		if r, ok := e["retryable"].(bool); !ok || r != *retryable {
			t.Errorf("error.retryable is %s and not %t", jsonType(e["retryable"]), *retryable)
		}
	}
	if d, present := e["detail"]; present {
		dm, ok := d.(map[string]any)
		if !ok {
			t.Fatalf("error.detail is %s, want an object", jsonType(d))
		}
		return dm
	}
	return nil
}

var notRetryable = func() *bool { b := false; return &b }()

// seedNamedHost inserts an active host with the given hostname.
func seedNamedHost(t *testing.T, pool *pgxpool.Pool, hostname string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO hosts (id, hostname, ip_address, created_by) VALUES ($1, $2, '192.0.2.41'::inet, $3)`,
		id, hostname, firstSeededUserID(t, pool)); err != nil {
		t.Fatalf("seed host %s: %v", hostname, err)
	}
	return id
}

// seedActiveRun inserts a queued or running scan_runs row with a fixed
// queued_at, the way the scheduler or an earlier request would have.
func seedActiveRun(t *testing.T, pool *pgxpool.Pool, hostID uuid.UUID, trigger, status, queuedAt string) uuid.UUID {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	var requestedBy any
	if trigger == "on_demand" {
		requestedBy = roleUserIDs[auth.RoleOpsLead]
	}
	var startedAt any
	if status == "running" {
		startedAt = queuedAt
	}
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO scan_runs (id, host_id, trigger_source, requested_by, status, queued_at, started_at)
		VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7::timestamptz)`,
		id, hostID, trigger, requestedBy, status, queuedAt, startedAt); err != nil {
		t.Fatalf("seed active run: %v", err)
	}
	return id
}

func countRows(t *testing.T, pool *pgxpool.Pool, what, q string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), q, args...).Scan(&n); err != nil {
		t.Fatalf("count %s: %v", what, err)
	}
	return n
}

func scanJobsForHost(t *testing.T, pool *pgxpool.Pool, hostID uuid.UUID) int {
	t.Helper()
	return countRows(t, pool, "scan jobs for host",
		`SELECT count(*) FROM job_queue WHERE job_type = 'scan' AND payload->>'host_id' = $1`, hostID.String())
}

func allScanJobs(t *testing.T, pool *pgxpool.Pool) int {
	t.Helper()
	return countRows(t, pool, "scan jobs", `SELECT count(*) FROM job_queue WHERE job_type = 'scan'`)
}

func runsForHost(t *testing.T, pool *pgxpool.Pool, hostID uuid.UUID) int {
	t.Helper()
	return countRows(t, pool, "scan runs for host", `SELECT count(*) FROM scan_runs WHERE host_id = $1`, hostID)
}

// settledAuditCount waits past several writer flushes, then polls until
// three consecutive readings agree, so a batched writer is not
// undercounted and a zero is not read before the first flush.
func settledAuditCount(t *testing.T, pool *pgxpool.Pool, q string, args ...any) int {
	t.Helper()
	time.Sleep(250 * time.Millisecond)
	last, steady := -1, 0
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		n := countRows(t, pool, "audit events", q, args...)
		if n == last {
			steady++
			if steady >= 2 {
				return n
			}
		} else {
			steady = 0
		}
		last = n
		time.Sleep(60 * time.Millisecond)
	}
	return countRows(t, pool, "audit events", q, args...)
}

// stoppedWorkerServer is the fixture with the in-process worker stopped,
// so queued runs stay queued while a test reads them.
func stoppedWorkerServer(t *testing.T) (string, *pgxpool.Pool) {
	t.Helper()
	url, pool, s := freshAPIServerWithHandles(t)
	s.StopWorker()
	return url, pool
}

// @ac AC-01
func TestHostSelectionScan_QueuesEachSelectedHost(t *testing.T) {
	t.Run("api-host-selection-scan/AC-01", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		if st := license.CurrentState(); st == nil || st.License != nil {
			t.Fatal("fixture precondition: no license may be installed")
		}
		alpha := seedNamedHost(t, pool, "alpha.ow101.example.org")
		bravo := seedNamedHost(t, pool, "bravo.ow101.example.org")
		charlie := seedNamedHost(t, pool, "charlie.ow101.example.org")
		_ = seedNamedHost(t, pool, "delta.ow101.example.org")
		wantDistinctIDs(t, "hosts", alpha, bravo, charlie)

		before := time.Now().Add(-time.Second)
		status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
			"ow101-ac01", selectionBody(t, charlie, alpha, bravo), ""))
		if status != http.StatusMultiStatus {
			t.Fatalf("status = %d, want 207", status)
		}
		res := selectionResults(t, body)
		want := []uuid.UUID{charlie, alpha, bravo}
		if len(res) != len(want) {
			t.Fatalf("results holds %d entries, want %d", len(res), len(want))
		}
		seen := map[uuid.UUID]bool{}
		for i, r := range res {
			if r.hostID != want[i] {
				t.Errorf("results[%d].host_id is not the host requested at that position", i)
			}
			if r.outcome != "queued" {
				t.Errorf("results[%d].outcome is not queued", i)
			}
			if r.scanID == uuid.Nil {
				t.Errorf("results[%d].scan_id is absent", i)
			}
			if seen[r.scanID] {
				t.Errorf("results[%d].scan_id repeats an earlier entry's", i)
			}
			seen[r.scanID] = true
			if r.status != "queued" {
				t.Errorf("results[%d].status is not queued", i)
			}
			if r.queuedAt.Before(before) || r.queuedAt.After(time.Now().Add(time.Second)) {
				t.Errorf("results[%d].queued_at is not the time of this request", i)
			}
		}
	})
}

// @ac AC-02
func TestHostSelectionScan_RecordsOneRunAndJobPerSelectedHost(t *testing.T) {
	t.Run("api-host-selection-scan/AC-02", func(t *testing.T) {
		for _, tc := range []struct{ name, corr string }{
			{"session", "req-ow101-ac02-session"},
			{"api_token", "req-ow101-ac02-token"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				url, pool := stoppedWorkerServer(t)
				alpha := seedNamedHost(t, pool, "alpha.ow101.example.org")
				bravo := seedNamedHost(t, pool, "bravo.ow101.example.org")
				charlie := seedNamedHost(t, pool, "charlie.ow101.example.org")
				delta := seedNamedHost(t, pool, "delta.ow101.example.org")

				c := selCaller{role: auth.RoleOpsLead}
				accountable := roleUserIDs[auth.RoleOpsLead]
				if tc.name == "api_token" {
					raw, _ := mintScanToken(t, url, auth.RoleOpsLead)
					c = selCaller{bearer: raw}
					accountable = roleUserIDs[auth.RoleAdmin]
				}
				status, body, hdr := sendSelection(t, selectionRequest(t, url, c, "ow101-ac02",
					selectionBody(t, alpha, bravo, charlie), tc.corr))
				if status != http.StatusMultiStatus {
					t.Fatalf("status = %d, want 207", status)
				}
				if hdr.Get("X-Correlation-Id") != tc.corr {
					t.Fatalf("the server did not keep the request's correlation id")
				}
				res := selectionResults(t, body)
				hosts := []uuid.UUID{alpha, bravo, charlie}
				if len(res) != 3 {
					t.Fatalf("results holds %d entries, want 3", len(res))
				}
				for i, h := range hosts {
					if res[i].hostID != h || res[i].scanID == uuid.Nil {
						t.Fatalf("results[%d] is not a scan for the host requested there", i)
					}
					var (
						n                       int
						id, reqBy               uuid.UUID
						trig, st, corrID, phost string
					)
					if err := pool.QueryRow(context.Background(), `
						SELECT count(*) OVER (), id, trigger_source, status, requested_by,
						       COALESCE(correlation_id, ''), host_id::text
						  FROM scan_runs WHERE host_id = $1`, h).Scan(&n, &id, &trig, &st, &reqBy, &corrID, &phost); err != nil {
						t.Fatalf("host %d: read scan_runs: %v", i, err)
					}
					if n != 1 {
						t.Errorf("host %d: scan_runs rows = %d, want 1", i, n)
					}
					if id != res[i].scanID {
						t.Errorf("host %d: scan_runs.id is not the returned scan_id", i)
					}
					if trig != "on_demand" || st != "queued" {
						t.Errorf("host %d: trigger_source/status are not on_demand/queued", i)
					}
					if reqBy != accountable {
						t.Errorf("host %d: requested_by is not the caller's accountable user", i)
					}
					if corrID != tc.corr {
						t.Errorf("host %d: correlation_id is not the request's", i)
					}
					jobs := countRows(t, pool, "job by id",
						`SELECT count(*) FROM job_queue WHERE id = $1 AND job_type = 'scan' AND payload->>'host_id' = $2`,
						res[i].scanID, h.String())
					if jobs != 1 {
						t.Errorf("host %d: scan jobs with the returned id and this host = %d, want 1", i, jobs)
					}
				}
				if n := runsForHost(t, pool, delta); n != 0 {
					t.Errorf("unselected host: scan_runs rows = %d, want 0", n)
				}
				if n := scanJobsForHost(t, pool, delta); n != 0 {
					t.Errorf("unselected host: scan jobs = %d, want 0", n)
				}
			})
		}
	})
}

// @ac AC-03
func TestHostSelectionScan_EmitsOneScanQueuedPerHost(t *testing.T) {
	t.Run("api-host-selection-scan/AC-03", func(t *testing.T) {
		for _, tc := range []struct{ name, corr string }{
			{"session", "req-ow101-ac03-session"},
			{"api_token", "req-ow101-ac03-token"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				url, pool := stoppedWorkerServer(t)
				alpha := seedNamedHost(t, pool, "alpha.ow101.example.org")
				bravo := seedNamedHost(t, pool, "bravo.ow101.example.org")
				charlie := seedNamedHost(t, pool, "charlie.ow101.example.org")

				c := selCaller{role: auth.RoleSecurityAdmin}
				actor := roleUserIDs[auth.RoleSecurityAdmin].String()
				requester := roleUserIDs[auth.RoleSecurityAdmin].String()
				if tc.name == "api_token" {
					raw, tokenID := mintScanToken(t, url, auth.RoleOpsLead)
					c = selCaller{bearer: raw}
					actor = tokenID.String()
					requester = roleUserIDs[auth.RoleAdmin].String()
				}
				status, body, _ := sendSelection(t, selectionRequest(t, url, c, "ow101-ac03",
					selectionBody(t, alpha, bravo, charlie), tc.corr))
				if status != http.StatusMultiStatus {
					t.Fatalf("status = %d, want 207", status)
				}
				res := selectionResults(t, body)
				if len(res) != 3 {
					t.Fatalf("results holds %d entries, want 3", len(res))
				}
				total := settledAuditCount(t, pool,
					`SELECT count(*) FROM audit_events WHERE action = 'scan.queued' AND correlation_id = $1`, tc.corr)
				if total != 3 {
					t.Errorf("scan.queued events under the correlation id = %d, want 3", total)
				}
				for i, h := range []uuid.UUID{alpha, bravo, charlie} {
					n := countRows(t, pool, "scan.queued for host", `
						SELECT count(*) FROM audit_events
						 WHERE action = 'scan.queued' AND correlation_id = $1
						   AND actor_id = $2
						   AND detail->>'scan_id' = $3 AND detail->>'host_id' = $4
						   AND detail->>'trigger' = 'on_demand' AND detail->>'requested_by' = $5`,
						tc.corr, actor, res[i].scanID.String(), h.String(), requester)
					if n != 1 {
						t.Errorf("host %d: scan.queued with the promised actor and detail = %d, want 1", i, n)
					}
				}
			})
		}
	})
}

// @ac AC-04
func TestHostSelectionScan_ActiveRunIsReportedNotRequeued(t *testing.T) {
	t.Run("api-host-selection-scan/AC-04", func(t *testing.T) {
		for _, tc := range []struct {
			name, host, trigger, status, queuedAt string
			// other is a second active run the entry must not name; "" for none.
			otherTrigger, otherStatus, otherQueuedAt string
			rows                                     int
		}{
			{"running_on_demand", "busy-a.ow101.example.org", "on_demand", "running", "2026-12-09T08:00:00Z", "", "", "", 1},
			{"queued_scheduled", "busy-b.ow101.example.org", "scheduled", "queued", "2026-12-09T08:05:00Z", "", "", "", 1},
			{"queued_and_running", "busy-c.ow101.example.org", "on_demand", "running", "2026-12-09T08:30:00Z",
				"scheduled", "queued", "2026-12-09T09:00:00Z", 2},
		} {
			t.Run(tc.name, func(t *testing.T) {
				url, pool := stoppedWorkerServer(t)
				host := seedNamedHost(t, pool, tc.host)
				existing := seedActiveRun(t, pool, host, tc.trigger, tc.status, tc.queuedAt)
				if tc.otherStatus != "" {
					_ = seedActiveRun(t, pool, host, tc.otherTrigger, tc.otherStatus, tc.otherQueuedAt)
				}
				wantQueuedAt, _ := time.Parse(time.RFC3339, tc.queuedAt)

				status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
					"ow101-ac04", selectionBody(t, host), "req-ow101-ac04-"+tc.trigger))
				if status != http.StatusMultiStatus {
					t.Fatalf("status = %d, want 207", status)
				}
				res := selectionResults(t, body)
				if len(res) != 1 || res[0].hostID != host {
					t.Fatalf("results is not one entry for the requested host")
				}
				r := res[0]
				if r.outcome != "already_active" {
					t.Errorf("outcome is not already_active")
				}
				if r.scanID != existing {
					t.Errorf("scan_id is not the existing run's id")
				}
				if r.status != tc.status {
					t.Errorf("status is not the existing run's status %s", tc.status)
				}
				if !r.queuedAt.Equal(wantQueuedAt) {
					t.Errorf("queued_at is not the existing run's queued_at")
				}
				if n := runsForHost(t, pool, host); n != tc.rows {
					t.Errorf("scan_runs rows for host = %d, want %d", n, tc.rows)
				}
				if n := countRows(t, pool, "named run",
					`SELECT count(*) FROM scan_runs WHERE id = $1 AND status = $2`, existing, tc.status); n != 1 {
					t.Errorf("the named run is not still %s", tc.status)
				}
				if n := scanJobsForHost(t, pool, host); n != 0 {
					t.Errorf("scan jobs for host = %d, want 0 (none added)", n)
				}
				if n := settledAuditCount(t, pool,
					`SELECT count(*) FROM audit_events WHERE action = 'scan.queued'`); n != 0 {
					t.Errorf("scan.queued events = %d, want 0", n)
				}
			})
		}
	})
}

// @ac AC-05
func TestHostSelectionScan_UnknownAndDeletedHostsLookTheSame(t *testing.T) {
	t.Run("api-host-selection-scan/AC-05", func(t *testing.T) {
		for _, name := range []string{"never_existed", "soft_deleted"} {
			t.Run(name, func(t *testing.T) {
				url, pool := stoppedWorkerServer(t)
				target := uuid.MustParse("0b5f3a2e-7c41-4d8e-9a6b-1f2e3d4c5b6a")
				if name == "soft_deleted" {
					target = seedNamedHost(t, pool, "gone.ow101.example.org")
					if _, err := pool.Exec(context.Background(),
						`UPDATE hosts SET deleted_at = '2026-12-08T12:00:00Z' WHERE id = $1`, target); err != nil {
						t.Fatalf("soft-delete host: %v", err)
					}
				}
				status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
					"ow101-ac05", selectionBody(t, target), ""))
				if status != http.StatusMultiStatus {
					t.Fatalf("status = %d, want 207", status)
				}
				res := selectionResults(t, body)
				if len(res) != 1 || res[0].hostID != target {
					t.Fatalf("results is not one entry for the requested id")
				}
				if res[0].outcome != "not_found" {
					t.Errorf("outcome is not not_found")
				}
				if !reflect.DeepEqual(res[0].keys, []string{"host_id", "outcome"}) {
					t.Errorf("the not_found entry carries %d fields, want exactly host_id and outcome", len(res[0].keys))
				}
				if n := runsForHost(t, pool, target); n != 0 {
					t.Errorf("scan_runs rows = %d, want 0", n)
				}
				if n := scanJobsForHost(t, pool, target); n != 0 {
					t.Errorf("scan jobs = %d, want 0", n)
				}
				if n := settledAuditCount(t, pool,
					`SELECT count(*) FROM audit_events WHERE action = 'scan.queued'`); n != 0 {
					t.Errorf("scan.queued events = %d, want 0", n)
				}
			})
		}
	})
}

// @ac AC-06
func TestHostSelectionScan_MixedSelection(t *testing.T) {
	t.Run("api-host-selection-scan/AC-06", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		busy := seedNamedHost(t, pool, "busy.ow101.example.org")
		existing := seedActiveRun(t, pool, busy, "on_demand", "running", "2026-12-09T08:10:00Z")
		idle := seedNamedHost(t, pool, "idle.ow101.example.org")
		unknown := uuid.MustParse("6d1c9e40-2b7a-4f3c-8e15-a0b9c8d7e6f5")
		if n := allScanJobs(t, pool); n != 0 {
			t.Fatalf("precondition: scan jobs = %d, want 0", n)
		}

		status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
			"ow101-ac06", selectionBody(t, busy, idle, unknown), ""))
		if status != http.StatusMultiStatus {
			t.Fatalf("status = %d, want 207", status)
		}
		res := selectionResults(t, body)
		if len(res) != 3 || res[0].hostID != busy || res[1].hostID != idle || res[2].hostID != unknown {
			t.Fatalf("results are not one entry per requested id in request order")
		}
		if res[0].outcome != "already_active" || res[0].scanID != existing || res[0].status != "running" {
			t.Errorf("results[0] is not already_active with the existing running run")
		}
		if res[1].outcome != "queued" || res[1].scanID == uuid.Nil || res[1].status != "queued" {
			t.Errorf("results[1] is not a queued scan")
		}
		if res[2].outcome != "not_found" {
			t.Errorf("results[2] is not not_found")
		}
		if n := allScanJobs(t, pool); n != 1 {
			t.Errorf("scan jobs = %d, want 1", n)
		}
		if n := countRows(t, pool, "job for idle host",
			`SELECT count(*) FROM job_queue WHERE id = $1 AND payload->>'host_id' = $2`,
			res[1].scanID, idle.String()); n != 1 {
			t.Errorf("the one job is not the idle host's returned scan_id")
		}
	})
}

// @ac AC-07
func TestHostSelectionScan_NothingQueueableStill207(t *testing.T) {
	t.Run("api-host-selection-scan/AC-07", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		busy := seedNamedHost(t, pool, "queued.ow101.example.org")
		existing := seedActiveRun(t, pool, busy, "on_demand", "queued", "2026-12-09T08:20:00Z")
		unknown := uuid.MustParse("9e8d7c6b-5a49-4382-b1a0-f9e8d7c6b5a4")

		status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
			"ow101-ac07", selectionBody(t, unknown, busy), ""))
		if status != http.StatusMultiStatus {
			t.Fatalf("status = %d, want 207", status)
		}
		res := selectionResults(t, body)
		if len(res) != 2 || res[0].hostID != unknown || res[1].hostID != busy {
			t.Fatalf("results are not one entry per requested id in request order")
		}
		if res[0].outcome != "not_found" {
			t.Errorf("results[0] is not not_found")
		}
		if res[1].outcome != "already_active" || res[1].scanID != existing || res[1].status != "queued" {
			t.Errorf("results[1] is not already_active with the existing queued run")
		}
		if n := allScanJobs(t, pool); n != 0 {
			t.Errorf("scan jobs = %d, want 0", n)
		}
	})
}

// @ac AC-08
func TestHostSelectionScan_ReplayReturnsStoredAnswer(t *testing.T) {
	t.Run("api-host-selection-scan/AC-08", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		alpha := seedNamedHost(t, pool, "alpha.ow101.example.org")
		bravo := seedNamedHost(t, pool, "bravo.ow101.example.org")
		charlie := seedNamedHost(t, pool, "charlie.ow101.example.org")
		raw := selectionBody(t, alpha, bravo, charlie)

		s1, b1, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead}, "ow101-ac08", raw, ""))
		if s1 != http.StatusMultiStatus {
			t.Fatalf("first status = %d, want 207", s1)
		}
		if r := selectionResults(t, b1); len(r) != 3 {
			t.Fatalf("first results hold %d entries, want 3", len(r))
		}
		s2, b2, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead}, "ow101-ac08", raw, ""))
		if s2 != http.StatusMultiStatus {
			t.Fatalf("replay status = %d, want 207", s2)
		}
		if !reflect.DeepEqual(b1, b2) {
			t.Errorf("the replay body is not JSON-equal to the first response")
		}
		if n := allScanJobs(t, pool); n != 3 {
			t.Errorf("scan jobs = %d, want 3", n)
		}
		if n := countRows(t, pool, "on-demand runs",
			`SELECT count(*) FROM scan_runs WHERE trigger_source = 'on_demand'`); n != 3 {
			t.Errorf("scan_runs rows = %d, want 3", n)
		}
		if n := settledAuditCount(t, pool,
			`SELECT count(*) FROM audit_events WHERE action = 'scan.queued'`); n != 3 {
			t.Errorf("scan.queued events = %d, want 3", n)
		}
	})
}

// @ac AC-09
func TestHostSelectionScan_KeyReuseWithOtherBytes409(t *testing.T) {
	t.Run("api-host-selection-scan/AC-09", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		alpha := seedNamedHost(t, pool, "alpha.ow101.example.org")
		bravo := seedNamedHost(t, pool, "bravo.ow101.example.org")
		charlie := seedNamedHost(t, pool, "charlie.ow101.example.org")

		s1, _, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
			"ow101-ac09", selectionBody(t, alpha, bravo, charlie), ""))
		if s1 != http.StatusMultiStatus {
			t.Fatalf("first status = %d, want 207", s1)
		}
		for _, tc := range []struct {
			name string
			body []byte
		}{
			{"subset", selectionBody(t, alpha, bravo)},
			{"reordered", selectionBody(t, charlie, bravo, alpha)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
					"ow101-ac09", tc.body, ""))
				wantErrorEnvelope(t, status, body, http.StatusConflict, "idempotency.key_reused", "client", notRetryable)
				if n := allScanJobs(t, pool); n != 3 {
					t.Errorf("scan jobs = %d, want 3", n)
				}
			})
		}
	})
}

// @ac AC-10
func TestHostSelectionScan_MissingIdempotencyKey400(t *testing.T) {
	t.Run("api-host-selection-scan/AC-10", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		host := seedNamedHost(t, pool, "nokey.ow101.example.org")
		status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
			"", selectionBody(t, host), ""))
		wantErrorEnvelope(t, status, body, http.StatusBadRequest, "request.missing_parameter", "client", notRetryable)
		if n := allScanJobs(t, pool); n != 0 {
			t.Errorf("scan jobs = %d, want 0", n)
		}
	})
}

// @ac AC-11
func TestHostSelectionScan_RoleWithoutHostWrite403(t *testing.T) {
	t.Run("api-host-selection-scan/AC-11", func(t *testing.T) {
		for _, tc := range []struct {
			role auth.RoleID
			corr string
		}{
			{auth.RoleViewer, "req-ow101-ac11-viewer"},
			{auth.RoleAuditor, "req-ow101-ac11-auditor"},
		} {
			t.Run(string(tc.role), func(t *testing.T) {
				url, pool := stoppedWorkerServer(t)
				host := seedNamedHost(t, pool, "guarded.ow101.example.org")
				status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: tc.role},
					"ow101-ac11", selectionBody(t, host), tc.corr))
				detail := wantErrorEnvelope(t, status, body, http.StatusForbidden, "authz.permission_denied", "policy", notRetryable)
				if p, ok := detail["required_permission"].(string); !ok || p != "host:write" {
					t.Errorf("error.detail.required_permission is %s and not host:write", jsonType(detail["required_permission"]))
				}
				if n := allScanJobs(t, pool); n != 0 {
					t.Errorf("scan jobs = %d, want 0", n)
				}
				n := settledAuditCount(t, pool, `
					SELECT count(*) FROM audit_events
					 WHERE action = 'authz.permission.denied' AND correlation_id = $1
					   AND actor_id = $2 AND detail->>'required_permission' = 'host:write'`,
					tc.corr, roleUserIDs[tc.role].String())
				if n != 1 {
					t.Errorf("authz.permission.denied events naming the caller = %d, want 1", n)
				}
			})
		}
	})
}

// @ac AC-12
func TestHostSelectionScan_Anonymous401(t *testing.T) {
	t.Run("api-host-selection-scan/AC-12", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		host := seedNamedHost(t, pool, "anon.ow101.example.org")
		status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{},
			"ow101-ac12", selectionBody(t, host), ""))
		wantErrorEnvelope(t, status, body, http.StatusUnauthorized, "auth.required", "client", notRetryable)
		if n := allScanJobs(t, pool); n != 0 {
			t.Errorf("scan jobs = %d, want 0", n)
		}
	})
}

// @ac AC-13
func TestHostSelectionScan_ListLengthOutOfRange400(t *testing.T) {
	t.Run("api-host-selection-scan/AC-13", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			count int
		}{
			{"empty", 0},
			{"over_limit", 101},
		} {
			t.Run(tc.name, func(t *testing.T) {
				url, pool := stoppedWorkerServer(t)
				ids := make([]uuid.UUID, tc.count)
				for i := range ids {
					ids[i] = seedNamedHost(t, pool, fmt.Sprintf("bulk-%03d.ow101.example.org", i))
				}
				status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
					"ow101-ac13", selectionBody(t, ids...), ""))
				detail := wantErrorEnvelope(t, status, body, http.StatusBadRequest, "validation.field_range", "client", notRetryable)
				if f, ok := detail["field"].(string); !ok || f != "host_ids" {
					t.Errorf("error.detail.field is %s and not host_ids", jsonType(detail["field"]))
				}
				for k, want := range map[string]float64{"min": 1, "max": 100, "actual": float64(tc.count)} {
					if v, ok := detail[k].(float64); !ok || v != want {
						t.Errorf("error.detail.%s is %s and not %v", k, jsonType(detail[k]), want)
					}
				}
				if n := allScanJobs(t, pool); n != 0 {
					t.Errorf("scan jobs = %d, want 0", n)
				}
			})
		}
	})
}

// @ac AC-14
func TestHostSelectionScan_DuplicateID400(t *testing.T) {
	t.Run("api-host-selection-scan/AC-14", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		host := seedNamedHost(t, pool, "twice.ow101.example.org")
		other := seedNamedHost(t, pool, "once.ow101.example.org")
		status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
			"ow101-ac14", selectionBody(t, host, other, host), ""))
		detail := wantErrorEnvelope(t, status, body, http.StatusBadRequest, "validation.invalid_value", "client", notRetryable)
		if f, ok := detail["field"].(string); !ok || f != "host_ids" {
			t.Errorf("error.detail.field is %s and not host_ids", jsonType(detail["field"]))
		}
		if n := allScanJobs(t, pool); n != 0 {
			t.Errorf("scan jobs = %d, want 0", n)
		}
	})
}

// @ac AC-15
func TestHostSelectionScan_MalformedBody400(t *testing.T) {
	t.Run("api-host-selection-scan/AC-15", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		host := seedNamedHost(t, pool, "shape.ow101.example.org")
		for _, tc := range []struct {
			name string
			raw  string
		}{
			{"not_json", "host_ids=all"},
			{"extra_field", `{"host_ids":["` + host.String() + `"],"framework":"cis"}`},
			{"not_uuid", `{"host_ids":["` + host.String() + `","web-01"]}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
					"ow101-ac15-"+tc.name, []byte(tc.raw), ""))
				wantErrorEnvelope(t, status, body, http.StatusBadRequest, "validation.invalid_body", "client", notRetryable)
				if n := allScanJobs(t, pool); n != 0 {
					t.Errorf("scan jobs = %d, want 0", n)
				}
			})
		}
	})
}

// @ac AC-16
func TestHostSelectionScan_MissingHostIDs400(t *testing.T) {
	t.Run("api-host-selection-scan/AC-16", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		_ = seedNamedHost(t, pool, "empty.ow101.example.org")
		status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
			"ow101-ac16", []byte("{}"), ""))
		detail := wantErrorEnvelope(t, status, body, http.StatusBadRequest, "validation.field_required", "client", notRetryable)
		if f, ok := detail["field"].(string); !ok || f != "host_ids" {
			t.Errorf("error.detail.field is %s and not host_ids", jsonType(detail["field"]))
		}
		if n := allScanJobs(t, pool); n != 0 {
			t.Errorf("scan jobs = %d, want 0", n)
		}
	})
}

// raceKind is one of the two operations a race fires.
type raceKind int

const (
	raceSelection raceKind = iota // postHostsScan
	raceSingle                    // postHostScan
)

// raceOutcome is what one racing request answered about the host.
type raceOutcome struct {
	status  int
	scanID  uuid.UUID // the scan id reported for the host, or uuid.Nil
	created bool      // 202, or a 207 entry with outcome queued
	code    string    // error.code on a 409
}

// buildRaceRequest prepares one racing request with a fresh key. It runs
// on the test goroutine, so it may fail the test.
func buildRaceRequest(t *testing.T, url string, kind raceKind, host uuid.UUID) *http.Request {
	t.Helper()
	key := "ow101-race-" + uuid.NewString()
	var req *http.Request
	if kind == raceSelection {
		req = selectionRequest(t, url, selCaller{role: auth.RoleOpsLead}, key, selectionBody(t, host), "")
	} else {
		req = asRole(t, "POST", url+"/api/v1/hosts/"+host.String()+"/scans", auth.RoleOpsLead, nil)
		req.Header.Set("Idempotency-Key", key)
	}
	attachBrowserCSRF(req)
	return req
}

// sendRaceRequest sends a prepared request and reads what it answered
// about the host. It runs on a goroutine of its own, so it never touches t.
func sendRaceRequest(req *http.Request, kind raceKind) raceOutcome {
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return raceOutcome{status: -1}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	out := raceOutcome{status: resp.StatusCode}
	switch {
	case kind == raceSingle && resp.StatusCode == http.StatusAccepted:
		if s, ok := m["scan_id"].(string); ok && hyphenatedUUID.MatchString(s) {
			out.scanID = uuid.MustParse(s)
		}
		out.created = true
	case kind == raceSingle && resp.StatusCode == http.StatusConflict:
		if e, ok := m["error"].(map[string]any); ok {
			out.code, _ = e["code"].(string)
		}
	case kind == raceSelection && resp.StatusCode == http.StatusMultiStatus:
		if arr, ok := m["results"].([]any); ok && len(arr) == 1 {
			if e, ok := arr[0].(map[string]any); ok {
				if s, ok := e["scan_id"].(string); ok && hyphenatedUUID.MatchString(s) {
					out.scanID = uuid.MustParse(s)
				}
				oc, _ := e["outcome"].(string)
				out.created = oc == "queued"
				if oc != "queued" && oc != "already_active" {
					out.code = "unexpected outcome"
				}
			}
		}
	}
	return out
}

// raceRepetitions is how many fresh hosts each race case uses.
const raceRepetitions = 50

// runEnqueueRace releases one request of each given kind for the same idle
// host from one barrier, raceRepetitions times on a fresh host each time,
// and checks the single-flight promise after each. It returns how many
// repetitions broke it, so a caller can report the rate.
func runEnqueueRace(t *testing.T, url string, pool *pgxpool.Pool, prefix string, kinds [2]raceKind) int {
	t.Helper()
	broken := 0
	for rep := 0; rep < raceRepetitions; rep++ {
		host := seedNamedHost(t, pool, fmt.Sprintf("%s-%02d.ow101.example.org", prefix, rep))
		start := make(chan struct{})
		results := make(chan raceOutcome, 2)
		for _, k := range kinds {
			req := buildRaceRequest(t, url, k, host)
			go func(req *http.Request, k raceKind) {
				<-start
				results <- sendRaceRequest(req, k)
			}(req, k)
		}
		close(start)
		outs := []raceOutcome{<-results, <-results}

		var runID uuid.UUID
		runs := 0
		rows, err := pool.Query(context.Background(),
			`SELECT id FROM scan_runs WHERE host_id = $1 AND status = 'queued'`, host)
		if err != nil {
			t.Fatalf("read runs: %v", err)
		}
		for rows.Next() {
			if err := rows.Scan(&runID); err != nil {
				t.Fatalf("scan run id: %v", err)
			}
			runs++
		}
		rows.Close()
		jobs := scanJobsForHost(t, pool, host)
		allRuns := runsForHost(t, pool, host)

		ok := runs == 1 && allRuns == 1 && jobs == 1
		created := 0
		for _, o := range outs {
			switch {
			case o.status == http.StatusConflict && o.code == "conflict.scan_active":
			case (o.status == http.StatusAccepted || o.status == http.StatusMultiStatus) && o.code == "":
				if o.scanID != runID {
					ok = false
				}
			default:
				ok = false
			}
			if o.created {
				created++
			}
		}
		if created != 1 {
			ok = false
		}
		if !ok {
			broken++
			t.Errorf("repetition %d: queued runs = %d, all runs = %d, scan jobs = %d, requests that created a run = %d, statuses %d and %d; want 1, 1, 1, 1",
				rep, runs, allRuns, jobs, created, outs[0].status, outs[1].status)
		}
	}
	return broken
}

// @ac AC-17
func TestHostSelectionScan_ConcurrentRequestsEnqueueOnce(t *testing.T) {
	t.Run("api-host-selection-scan/AC-17", func(t *testing.T) {
		for _, tc := range []struct {
			name  string
			kinds [2]raceKind
		}{
			{"two_selections", [2]raceKind{raceSelection, raceSelection}},
			{"selection_and_single", [2]raceKind{raceSelection, raceSingle}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				url, pool := stoppedWorkerServer(t)
				broken := runEnqueueRace(t, url, pool, "race-"+strings.ReplaceAll(tc.name, "_", ""), tc.kinds)
				t.Logf("%s: %d of %d repetitions broke single-flight", tc.name, broken, raceRepetitions)
				if n := settledAuditCount(t, pool,
					`SELECT count(*) FROM audit_events WHERE action = 'scan.queued'`); n != raceRepetitions {
					t.Errorf("scan.queued events = %d, want %d (one per repetition)", n, raceRepetitions)
				}
			})
		}
	})
}

// @ac AC-18
func TestHostSelectionScan_FailedInsertPersistsNothing(t *testing.T) {
	t.Run("api-host-selection-scan/AC-18", func(t *testing.T) {
		url, pool := stoppedWorkerServer(t)
		ctx := context.Background()
		alpha := seedNamedHost(t, pool, "alpha.ow101.example.org")
		bravo := seedNamedHost(t, pool, "bravo.ow101.example.org")
		charlie := seedNamedHost(t, pool, "charlie.ow101.example.org")

		if _, err := pool.Exec(ctx, `
			CREATE FUNCTION ow101_refuse_run() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'ow101 test: refuse scan_runs insert'; END $$`); err != nil {
			t.Fatalf("create function: %v", err)
		}
		if _, err := pool.Exec(ctx, `
			CREATE TRIGGER ow101_refuse_run BEFORE INSERT ON scan_runs
			FOR EACH ROW WHEN (NEW.host_id = '`+bravo.String()+`'::uuid)
			EXECUTE FUNCTION ow101_refuse_run()`); err != nil {
			t.Fatalf("create trigger: %v", err)
		}
		t.Cleanup(func() {
			_, _ = pool.Exec(context.Background(), `DROP TRIGGER IF EXISTS ow101_refuse_run ON scan_runs`)
			_, _ = pool.Exec(context.Background(), `DROP FUNCTION IF EXISTS ow101_refuse_run()`)
		})

		status, body, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
			"ow101-ac18", selectionBody(t, alpha, bravo, charlie), ""))
		wantErrorEnvelope(t, status, body, http.StatusInternalServerError, "server.internal", "server", nil)

		for i, h := range []uuid.UUID{alpha, bravo, charlie} {
			if n := scanJobsForHost(t, pool, h); n != 0 {
				t.Errorf("host %d: scan jobs = %d, want 0", i, n)
			}
			if n := runsForHost(t, pool, h); n != 0 {
				t.Errorf("host %d: scan_runs rows = %d, want 0", i, n)
			}
		}
		if n := settledAuditCount(t, pool,
			`SELECT count(*) FROM audit_events WHERE action = 'scan.queued'`); n != 0 {
			t.Errorf("scan.queued events = %d, want 0", n)
		}

		// Positive control on the same instruments.
		if _, err := pool.Exec(ctx, `DROP TRIGGER ow101_refuse_run ON scan_runs`); err != nil {
			t.Fatalf("drop trigger: %v", err)
		}
		cs, cb, _ := sendSelection(t, selectionRequest(t, url, selCaller{role: auth.RoleOpsLead},
			"ow101-ac18-control", selectionBody(t, alpha, bravo, charlie), ""))
		if cs != http.StatusMultiStatus {
			t.Fatalf("control: status = %d, want 207", cs)
		}
		if r := selectionResults(t, cb); len(r) != 3 {
			t.Fatalf("control: results hold %d entries, want 3", len(r))
		}
		if n := allScanJobs(t, pool); n != 3 {
			t.Errorf("control: scan jobs = %d, want 3; the count cannot see a job", n)
		}
	})
}
