// @spec api-audit-events-query

package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	neturl "net/url"
	"regexp"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// The fixture actions match the named inputs of api-audit-events-query
// AC-13 and AC-18. No production code emits them, so a filter on
// exportAbsentAction matches nothing unless the handler ignores it.
const (
	exportAbsentAction    = "fixture.export.absent"
	exportPresentAction   = "fixture.export.present"
	exportUnrelatedAction = "fixture.export.unrelated"
	exportCSVHeaderLine   = "occurred_at,action,message,severity,actor_type,actor_label,actor_id,resource_type,resource_id,correlation_id\n"
)

// seedExportEvent stores one audit event with the given action and returns
// the id the test generated for it.
func seedExportEvent(t *testing.T, pool *pgxpool.Pool, action string) string {
	t.Helper()
	id := uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO audit_events
		   (id, correlation_id, actor_type, action, severity, occurred_at)
		 VALUES ($1, $2, 'system', $3, 'info', now())`,
		id, "corr-"+id.String(), action); err != nil {
		t.Fatalf("seed audit event: %v", err)
	}
	return id.String()
}

// getExport calls GET /api/v1/audit/events/export as the seeded auditor
// with the given query and returns the response and its whole body.
func getExport(t *testing.T, baseURL string, query neturl.Values) (*http.Response, []byte) {
	t.Helper()
	resp := doReq(t, asRole(t, "GET", baseURL+"/api/v1/audit/events/export?"+query.Encode(), auth.RoleAuditor, nil))
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET /api/v1/audit/events/export: reading the body failed")
	}
	return resp, body
}

// exportFilename is the attachment name C-08 promises: audit-log- and a
// UTC timestamp, with the format's extension.
var exportFilename = regexp.MustCompile(`^audit-log-(\d{8}-\d{6})\.(csv|json)$`)

// checkExportHeaders asserts the status, the media type and the attachment
// disposition every successful export promises (C-08): an attachment named
// audit-log-<UTC YYYYMMDD-HHMMSS>.<ext>, stamped between sent (taken just
// before the request) and now.
func checkExportHeaders(t *testing.T, resp *http.Response, wantMediaType, ext string, sent time.Time) {
	t.Helper()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/audit/events/export status = %d, want 200", resp.StatusCode)
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || mt != wantMediaType {
		t.Errorf("Content-Type media type is not %s", wantMediaType)
	}
	disp, params, err := mime.ParseMediaType(resp.Header.Get("Content-Disposition"))
	if err != nil || disp != "attachment" {
		t.Errorf("Content-Disposition is not an attachment")
		return
	}
	m := exportFilename.FindStringSubmatch(params["filename"])
	if m == nil || m[2] != ext {
		t.Errorf("attachment filename is not audit-log-<YYYYMMDD-HHMMSS>.%s", ext)
		return
	}
	stamp, err := time.ParseInLocation("20060102-150405", m[1], time.UTC)
	if err != nil || stamp.Before(sent.UTC().Truncate(time.Second)) || stamp.After(time.Now().UTC()) {
		t.Errorf("attachment filename timestamp is not the UTC time of the request")
	}
}

// @ac AC-13
// api-audit-events-query/AC-13 (v1.6.0): a JSON export's body is a
// top-level array holding exactly the filtered events, newest first. Zero
// matches give [] and never null (CP bugs/OW-OW-166); one match gives that
// event; three matches come newest first.
func TestAPI_AuditEvents_ExportJSONArray(t *testing.T) {
	t.Run("api-audit-events-query/AC-13", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		unrelatedID := seedExportEvent(t, pool, exportUnrelatedAction)
		presentID := seedExportEvent(t, pool, exportPresentAction)
		const orderedAction = "fixture.export.ordered"
		seedAuditRows(t, pool,
			storedAuditEvent{ID: fixtureID(1301), Action: orderedAction, OccurredAt: fixtureTime(t, "2026-05-09T00:01:00Z")},
			storedAuditEvent{ID: fixtureID(1302), Action: orderedAction, OccurredAt: fixtureTime(t, "2026-05-09T00:02:00Z")},
			storedAuditEvent{ID: fixtureID(1303), Action: orderedAction, OccurredAt: fixtureTime(t, "2026-05-09T00:03:00Z")},
		)

		type wantEvent struct{ id, action string }
		cases := []struct {
			name         string
			filterAction string
			want         []wantEvent
		}{
			{name: "zero_match", filterAction: exportAbsentAction, want: []wantEvent{}},
			{name: "one_match", filterAction: exportPresentAction, want: []wantEvent{{id: presentID, action: exportPresentAction}}},
			{name: "three_match", filterAction: orderedAction, want: []wantEvent{
				{id: fixtureID(1303), action: orderedAction},
				{id: fixtureID(1302), action: orderedAction},
				{id: fixtureID(1301), action: orderedAction},
			}},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sent := time.Now()
				resp, body := getExport(t, url, neturl.Values{
					"format": {"json"},
					"action": {tc.filterAction},
				})
				checkExportHeaders(t, resp, "application/json", "json", sent)

				// Decode the raw body into any, so JSON null stays
				// distinguishable from []: a decoded slice reads both as
				// length 0.
				var top any
				if err := json.Unmarshal(bytes.TrimSpace(body), &top); err != nil {
					t.Fatalf("body is not valid JSON")
				}
				arr, ok := top.([]any)
				if !ok {
					t.Fatalf("body's top-level JSON value is %s, want an array", jsonKind(top))
				}
				if len(arr) != len(tc.want) {
					t.Fatalf("body array length = %d, want %d", len(arr), len(tc.want))
				}

				seen := map[string]bool{}
				for i, el := range arr {
					obj, ok := el.(map[string]any)
					if !ok {
						t.Fatalf("body[%d] is %s, want an object", i, jsonKind(el))
					}
					id, ok := obj["id"].(string)
					if !ok {
						t.Fatalf("body[%d].id is %s, want a string", i, jsonKind(obj["id"]))
					}
					if id == unrelatedID {
						t.Errorf("body[%d] is the unrelated event the filter excludes", i)
					}
					if seen[id] {
						t.Errorf("body[%d].id repeats an earlier element's id", i)
					}
					seen[id] = true
					// Newest first: element i is the i-th expected event.
					if i < len(tc.want) && id != tc.want[i].id {
						t.Errorf("body[%d] is not the expected event at that position", i)
					}
				}
				for _, w := range tc.want {
					if !seen[w.id] {
						t.Errorf("body lacks the seeded %s event", w.action)
						continue
					}
					for i, el := range arr {
						obj := el.(map[string]any)
						if obj["id"] != w.id {
							continue
						}
						action, ok := obj["action"].(string)
						if !ok {
							t.Errorf("body[%d].action is %s, want a string", i, jsonKind(obj["action"]))
						} else if action != w.action {
							t.Errorf("body[%d].action is not the seeded event's action %s", i, w.action)
						}
					}
				}
			})
		}
	})
}

// @ac AC-18
// api-audit-events-query/AC-18 (v1.6.0): a CSV export whose filter matches
// no event is the header row alone, with no data row.
func TestAPI_AuditEvents_ExportEmptyCSVKeepsHeader(t *testing.T) {
	t.Run("api-audit-events-query/AC-18", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		seedExportEvent(t, pool, exportUnrelatedAction)

		sent := time.Now()
		resp, body := getExport(t, url, neturl.Values{
			"format": {"csv"},
			"action": {exportAbsentAction},
		})
		checkExportHeaders(t, resp, "text/csv", "csv", sent)
		if ct := resp.Header.Get("Content-Type"); ct != "text/csv; charset=utf-8" {
			t.Errorf("Content-Type is not exactly text/csv; charset=utf-8")
		}
		if string(body) != exportCSVHeaderLine {
			lines := bytes.Count(body, []byte("\n"))
			t.Errorf("CSV body is not exactly the header row; it has %d bytes and %d line endings", len(body), lines)
		}
	})
}
