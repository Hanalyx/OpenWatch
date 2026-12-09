package server

// Fixtures and response checks shared by the api-audit-events-query tests.
// Failure messages name the route, the field and the JSON type found. They
// never print a value the server sent; an expected value is printed only
// when the test itself chose it.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/jackc/pgx/v5/pgxpool"
)

// storedAuditEvent is one stored audit event. An empty string or a nil slice is
// stored as SQL NULL.
type storedAuditEvent struct {
	ID            string
	CorrelationID string
	ActorType     string
	ActorID       string
	ActorLabel    string
	Action        string
	ResourceType  string
	ResourceID    string
	Severity      string
	Detail        []byte
	Redactions    []string
	OccurredAt    time.Time
}

// fixtureID returns the fixed, canonical UUID the spec names for fixture n.
func fixtureID(n int) string {
	return fmt.Sprintf("00000000-0000-7000-8000-%012d", n)
}

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// clearAuditEvents empties audit_events so a case sees only its own rows.
// The package's tests run one at a time, so this touches no other test.
// The audit writer is asynchronous and has no flush call, so an event an
// earlier request emitted can land after the TRUNCATE. Poll until the
// table has stayed empty across two readings.
func clearAuditEvents(t *testing.T, pool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, "TRUNCATE TABLE audit_events"); err != nil {
		t.Fatalf("truncate audit_events: %v", err)
	}
	emptyReadings := 0
	for attempt := 0; attempt < 40 && emptyReadings < 2; attempt++ {
		time.Sleep(100 * time.Millisecond)
		var n int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM audit_events").Scan(&n); err != nil {
			t.Fatalf("count audit_events: %v", err)
		}
		if n == 0 {
			emptyReadings++
			continue
		}
		emptyReadings = 0
		if _, err := pool.Exec(ctx, "TRUNCATE TABLE audit_events"); err != nil {
			t.Fatalf("truncate audit_events: %v", err)
		}
	}
	if emptyReadings < 2 {
		t.Fatalf("audit_events did not stay empty after TRUNCATE")
	}
}

// fixtureTime parses an RFC 3339 instant the spec names.
func fixtureTime(t *testing.T, s string) time.Time {
	t.Helper()
	ts, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t.Fatalf("fixture time %q does not parse", s)
	}
	return ts
}

// fixtureRange returns n events with ids fixtureID(base+1..base+n) at
// start plus i*step, oldest first.
func fixtureRange(base, n int, start time.Time, step time.Duration, action string) []storedAuditEvent {
	rows := make([]storedAuditEvent, 0, n)
	for i := 1; i <= n; i++ {
		rows = append(rows, storedAuditEvent{
			ID: fixtureID(base + i), Action: action, Severity: "info",
			OccurredAt: start.Add(time.Duration(i) * step),
		})
	}
	return rows
}

// fixtureIDsDesc returns fixtureID(base+hi) down to fixtureID(base+lo).
func fixtureIDsDesc(base, hi, lo int) []string {
	ids := make([]string, 0, hi-lo+1)
	for i := hi; i >= lo; i-- {
		ids = append(ids, fixtureID(base+i))
	}
	return ids
}

// seedAuditRows stores rows with parameterized SQL.
func seedAuditRows(t *testing.T, pool *pgxpool.Pool, rows ...storedAuditEvent) {
	t.Helper()
	for i, r := range rows {
		actorType := r.ActorType
		if actorType == "" {
			actorType = "system"
		}
		corr := r.CorrelationID
		if corr == "" {
			corr = "corr-" + r.ID
		}
		var detail any
		if r.Detail != nil {
			detail = r.Detail
		}
		var redactions any
		if r.Redactions != nil {
			redactions = r.Redactions
		}
		if _, err := pool.Exec(context.Background(),
			`INSERT INTO audit_events
			   (id, correlation_id, actor_type, actor_id, actor_label, action,
			    resource_type, resource_id, severity, detail, redactions, occurred_at)
			 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
			r.ID, corr, actorType, nullIfEmpty(r.ActorID), nullIfEmpty(r.ActorLabel), r.Action,
			nullIfEmpty(r.ResourceType), nullIfEmpty(r.ResourceID), nullIfEmpty(r.Severity),
			detail, redactions, r.OccurredAt); err != nil {
			t.Fatalf("seed audit row %d: %v", i, err)
		}
	}
}

// fetch runs req and returns the response with its whole body read.
func fetch(t *testing.T, req *http.Request) (*http.Response, []byte) {
	t.Helper()
	route := requestRoute(req.Method, req.URL.String())
	resp := doReq(t, req)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s: reading the body failed", route)
	}
	return resp, body
}

// decodeAuditObject decodes a JSON object body, failing on any other JSON type.
func decodeAuditObject(t *testing.T, what string, body []byte) map[string]any {
	t.Helper()
	var top any
	if err := json.Unmarshal(bytes.TrimSpace(body), &top); err != nil {
		t.Fatalf("%s: body is not valid JSON", what)
	}
	obj, ok := top.(map[string]any)
	if !ok {
		t.Fatalf("%s: body is %s, want an object", what, jsonKind(top))
	}
	return obj
}

// wantMediaType fails unless the Content-Type media type is want.
func wantMediaType(t *testing.T, what string, resp *http.Response, want string) {
	t.Helper()
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mt != want {
		t.Errorf("%s: Content-Type media type is not %s", what, want)
	}
}

// auditPage calls getAuditEvents as role with the raw query (without "?")
// and returns the decoded AuditEventsPage after checking the declared
// status, media type and the schema's required keys and their types.
func auditPage(t *testing.T, baseURL string, role auth.RoleID, query string) (items []map[string]any, page map[string]any) {
	t.Helper()
	const what = "GET /api/v1/audit/events"
	path := baseURL + "/api/v1/audit/events"
	if query != "" {
		path += "?" + query
	}
	resp, body := fetch(t, asRole(t, "GET", path, role, nil))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s status = %d, want 200", what, resp.StatusCode)
	}
	wantMediaType(t, what, resp, "application/json")
	page = decodeAuditObject(t, what, body)
	rawItems, ok := page["items"].([]any)
	if !ok {
		t.Fatalf("%s: items is %s, want an array", what, jsonKind(page["items"]))
	}
	if _, present := page["next_cursor"]; !present {
		t.Fatalf("%s: the required next_cursor key is missing", what)
	}
	switch page["next_cursor"].(type) {
	case nil, string:
	default:
		t.Fatalf("%s: next_cursor is %s, want a string or null", what, jsonKind(page["next_cursor"]))
	}
	for i, el := range rawItems {
		obj, ok := el.(map[string]any)
		if !ok {
			t.Fatalf("%s: items[%d] is %s, want an object", what, i, jsonKind(el))
		}
		items = append(items, obj)
	}
	return items, page
}

// itemIDs returns each item's id, checking it is a string and is not
// repeated.
func itemIDs(t *testing.T, what string, items []map[string]any) []string {
	t.Helper()
	ids := make([]string, 0, len(items))
	seen := map[string]bool{}
	for i, it := range items {
		id, ok := it["id"].(string)
		if !ok {
			t.Fatalf("%s: items[%d].id is %s, want a string", what, i, jsonKind(it["id"]))
		}
		if seen[id] {
			t.Errorf("%s: items[%d].id repeats an earlier item's id", what, i)
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids
}

// wantIDsInOrder fails unless got is exactly want, in order. want holds
// fixture ids the test chose, so it may be printed.
func wantIDsInOrder(t *testing.T, what string, got, want []string) {
	t.Helper()
	if len(got) != len(want) {
		t.Errorf("%s: %d items, want %d", what, len(got), len(want))
		return
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%s: item %d is not fixture %s", what, i, want[i])
		}
	}
}

// wantEnvelope checks an ErrorEnvelope: the status, the media type, the
// required fields' types and the promised code, fault, retryable and
// detail values. Every expected value is the test's own.
func wantEnvelope(t *testing.T, what string, resp *http.Response, body []byte, status int, code, fault string, detail map[string]string) {
	t.Helper()
	if resp.StatusCode != status {
		t.Fatalf("%s status = %d, want %d", what, resp.StatusCode, status)
	}
	wantMediaType(t, what, resp, "application/json")
	top := decodeAuditObject(t, what, body)
	if _, leaked := top["items"]; leaked {
		t.Errorf("%s: an error body carries an items key", what)
	}
	env, ok := top["error"].(map[string]any)
	if !ok {
		t.Fatalf("%s: error is %s, want an object", what, jsonKind(top["error"]))
	}
	for key, want := range map[string]string{"code": code, "fault": fault} {
		got, ok := env[key].(string)
		if !ok {
			t.Errorf("%s: error.%s is %s, want a string", what, key, jsonKind(env[key]))
		} else if got != want {
			t.Errorf("%s: error.%s is not %s", what, key, want)
		}
	}
	if r, ok := env["retryable"].(bool); !ok {
		t.Errorf("%s: error.retryable is %s, want a boolean", what, jsonKind(env["retryable"]))
	} else if r {
		t.Errorf("%s: error.retryable is true, want false", what)
	}
	if _, ok := env["human_message"].(string); !ok {
		t.Errorf("%s: error.human_message is %s, want a string", what, jsonKind(env["human_message"]))
	}
	if len(detail) == 0 {
		return
	}
	d, ok := env["detail"].(map[string]any)
	if !ok {
		t.Errorf("%s: error.detail is %s, want an object", what, jsonKind(env["detail"]))
		return
	}
	for key, want := range detail {
		got, ok := d[key].(string)
		if !ok {
			t.Errorf("%s: error.detail.%s is %s, want a string", what, key, jsonKind(d[key]))
		} else if got != want {
			t.Errorf("%s: error.detail.%s is not %s", what, key, want)
		}
	}
}
