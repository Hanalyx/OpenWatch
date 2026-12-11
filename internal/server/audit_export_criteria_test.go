// @spec api-audit-events-query

package server

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/jackc/pgx/v5/pgxpool"
)

// exportCSVColumns is the header row C-08 promises, in order.
var exportCSVColumns = []string{
	"occurred_at", "action", "message", "severity", "actor_type",
	"actor_label", "actor_id", "resource_type", "resource_id", "correlation_id",
}

// exportAs calls getAuditEventsExport as role (empty for anonymous) with
// the raw query, without "?".
func exportAs(t *testing.T, baseURL string, role auth.RoleID, query string) (*http.Response, []byte) {
	t.Helper()
	path := baseURL + "/api/v1/audit/events/export"
	if query != "" {
		path += "?" + query
	}
	return fetch(t, asRole(t, "GET", path, role, nil))
}

// exportJSONIDs decodes a JSON export: a top-level array of objects, each
// with a string id. It returns the ids in body order.
func exportJSONIDs(t *testing.T, what string, body []byte) []string {
	t.Helper()
	var top any
	if err := json.Unmarshal(bytes.TrimSpace(body), &top); err != nil {
		t.Fatalf("%s: body is not valid JSON", what)
	}
	arr, ok := top.([]any)
	if !ok {
		t.Fatalf("%s: body is %s, want an array", what, jsonKind(top))
	}
	items := make([]map[string]any, 0, len(arr))
	for i, el := range arr {
		obj, ok := el.(map[string]any)
		if !ok {
			t.Fatalf("%s: body[%d] is %s, want an object", what, i, jsonKind(el))
		}
		items = append(items, obj)
	}
	return itemIDs(t, what, items)
}

// exportCSVRows parses a CSV export, checks its header row is exactly
// exportCSVColumns, and returns the data rows.
func exportCSVRows(t *testing.T, what string, body []byte) [][]string {
	t.Helper()
	records, err := csv.NewReader(bytes.NewReader(body)).ReadAll()
	if err != nil {
		t.Fatalf("%s: body is not valid CSV", what)
	}
	if len(records) == 0 {
		t.Fatalf("%s: CSV has no header row", what)
	}
	if strings.Join(records[0], ",") != strings.Join(exportCSVColumns, ",") {
		t.Fatalf("%s: CSV header row is not %s", what, strings.Join(exportCSVColumns, ","))
	}
	return records[1:]
}

// noAttachment fails when a response that exports nothing names a file.
func noAttachment(t *testing.T, what string, resp *http.Response) {
	t.Helper()
	if resp.Header.Get("Content-Disposition") != "" {
		t.Errorf("%s: a refused export sets Content-Disposition", what)
	}
}

// @ac AC-21
// api-audit-events-query/AC-21 (v1.6.0, split from AC-16): each role that
// holds audit:export gets 200 and the stored event from the export.
func TestAPI_AuditEvents_ExportAllowedForAuditExportRoles(t *testing.T) {
	t.Run("api-audit-events-query/AC-21", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		clearAuditEvents(t, pool)
		seedAuditRows(t, pool, storedAuditEvent{ID: fixtureID(2101), Action: "fixture.access.export", OccurredAt: fixtureTime(t, "2026-05-13T00:01:00Z")})
		for _, role := range []auth.RoleID{auth.RoleAuditor, auth.RoleSecurityAdmin, auth.RoleAdmin} {
			t.Run(string(role), func(t *testing.T) {
				sent := time.Now()
				resp, body := exportAs(t, url, role, "format=json&action=fixture.access.export")
				checkExportHeaders(t, resp, "application/json", "json", sent)
				wantIDsInOrder(t, string(role), exportJSONIDs(t, string(role), body), []string{fixtureID(2101)})
			})
		}
	})
}

// @ac AC-23
// api-audit-events-query/AC-23 (v1.6.0, split from AC-14): a CSV export
// neutralizes a formula-injection cell, and no cell of the row begins with
// a formula character.
func TestAPI_AuditEvents_ExportCSVNeutralizesFormulaCells(t *testing.T) {
	t.Run("api-audit-events-query/AC-23", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		clearAuditEvents(t, pool)
		seedAuditRows(t, pool, storedAuditEvent{
			ID: fixtureID(2301), Action: "fixture.export.formula", ActorType: "user",
			ActorLabel: "=danger", OccurredAt: fixtureTime(t, "2026-05-14T00:01:00Z"),
		})
		sent := time.Now()
		resp, body := exportAs(t, url, auth.RoleAuditor, "format=csv&action=fixture.export.formula")
		checkExportHeaders(t, resp, "text/csv", "csv", sent)
		rows := exportCSVRows(t, "formula export", body)
		if len(rows) != 1 {
			t.Fatalf("CSV has %d data rows, want 1", len(rows))
		}
		if rows[0][5] != "'=danger" {
			t.Errorf("actor_label cell is not the neutralized '=danger")
		}
		for i, cell := range rows[0] {
			if cell != "" && strings.ContainsRune("=+-@\t\r", rune(cell[0])) {
				t.Errorf("data row cell %d (%s) begins with a formula character", i, exportCSVColumns[i])
			}
		}
	})
}

// @ac AC-24
// api-audit-events-query/AC-24 (v1.6.0): resource_type and resource_id
// each narrow the export, and together they are ANDed.
func TestAPI_AuditEvents_ExportResourceFilters(t *testing.T) {
	t.Run("api-audit-events-query/AC-24", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		clearAuditEvents(t, pool)
		seedAuditRows(t, pool,
			storedAuditEvent{ID: fixtureID(2401), Action: "fixture.export.resource", ResourceType: "host", ResourceID: "res-a", OccurredAt: fixtureTime(t, "2026-05-15T00:01:00Z")},
			storedAuditEvent{ID: fixtureID(2402), Action: "fixture.export.resource", ResourceType: "host", ResourceID: "res-b", OccurredAt: fixtureTime(t, "2026-05-15T00:02:00Z")},
			storedAuditEvent{ID: fixtureID(2403), Action: "fixture.export.resource", ResourceType: "credential", ResourceID: "res-a", OccurredAt: fixtureTime(t, "2026-05-15T00:03:00Z")},
		)
		for _, tc := range []struct {
			name, query string
			want        []string
		}{
			{"type_and_id", "format=json&resource_type=host&resource_id=res-a", []string{fixtureID(2401)}},
			{"id_only", "format=json&resource_id=res-a", []string{fixtureID(2403), fixtureID(2401)}},
			{"type_only", "format=json&resource_type=host", []string{fixtureID(2402), fixtureID(2401)}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sent := time.Now()
				resp, body := exportAs(t, url, auth.RoleAuditor, tc.query)
				checkExportHeaders(t, resp, "application/json", "json", sent)
				wantIDsInOrder(t, tc.name, exportJSONIDs(t, tc.name, body), tc.want)
			})
		}
	})
}

// @ac AC-25
// api-audit-events-query/AC-25 (v1.6.0): an anonymous export gets the 401
// envelope naming audit:export and no attachment.
func TestAPI_AuditEvents_ExportAnonymousDenied(t *testing.T) {
	t.Run("api-audit-events-query/AC-25", func(t *testing.T) {
		url, _ := freshAPIServer(t)
		resp, body := exportAs(t, url, "", "")
		noAttachment(t, "anonymous export", resp)
		wantEnvelope(t, "anonymous GET /api/v1/audit/events/export", resp, body,
			http.StatusUnauthorized, "auth.required", "client", map[string]string{"required_permission": "audit:export"})
	})
}

// @ac AC-27
// api-audit-events-query/AC-27 (v1.6.0, split from AC-17): a query
// parameter the export does not declare is refused with 400 naming it,
// and nothing is exported.
func TestAPI_AuditEvents_ExportRefusesUndeclaredParameter(t *testing.T) {
	t.Run("api-audit-events-query/AC-27", func(t *testing.T) {
		url, _ := freshAPIServer(t)
		for _, tc := range []struct{ name, query, unknown string }{
			{"misspelled_filter", "correlation_id=fixture-corr-a&actr_type=user", "actr_type"},
			{"list_only_parameter", "limit=5", "limit"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resp, body := exportAs(t, url, auth.RoleAuditor, tc.query)
				noAttachment(t, tc.name, resp)
				wantEnvelope(t, tc.name, resp, body,
					http.StatusBadRequest, "request.unknown_parameter", "client", nil)
				env, _ := decodeAuditObject(t, tc.name, body)["error"].(map[string]any)
				if hm, _ := env["human_message"].(string); !strings.Contains(hm, tc.unknown) {
					t.Errorf("%s: error.human_message does not name %s", tc.name, tc.unknown)
				}
			})
		}
	})
}

// @ac AC-28
// api-audit-events-query/AC-28 (v1.6.0, split from AC-17): the list keeps
// ignoring a parameter it does not declare; it neither refuses nor applies
// it.
func TestAPI_AuditEvents_ListIgnoresUndeclaredParameter(t *testing.T) {
	t.Run("api-audit-events-query/AC-28", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		clearAuditEvents(t, pool)
		// actor_type is system, so applying actr_type=user as actor_type
		// would drop it.
		seedAuditRows(t, pool, storedAuditEvent{ID: fixtureID(2801), Action: "fixture.list.lenient", ActorType: "system", OccurredAt: fixtureTime(t, "2026-05-16T00:01:00Z")})
		items, _ := auditPage(t, url, auth.RoleAuditor, "actr_type=user")
		wantIDsInOrder(t, "lenient list", itemIDs(t, "lenient list", items), []string{fixtureID(2801)})
	})
}

// seedExportCap stores n events with action fixture.export.cap at
// 2026-05-12T00:00:00Z minus 1..n seconds.
func seedExportCap(t *testing.T, pool *pgxpool.Pool, n int) {
	t.Helper()
	if _, err := pool.Exec(context.Background(),
		`INSERT INTO audit_events (id, correlation_id, actor_type, action, severity, occurred_at)
		 SELECT gen_random_uuid(), 'fixture-corr-cap', 'system', $1, 'info',
		        $2::timestamptz - g * interval '1 second'
		 FROM generate_series(1, $3::int) AS g`,
		"fixture.export.cap", fixtureTime(t, "2026-05-12T00:00:00Z"), n); err != nil {
		t.Fatalf("seed %d cap events: %v", n, err)
	}
}

// @ac AC-30
// api-audit-events-query/AC-30 (v1.6.0): an export that reaches the 10000
// cap is flagged with X-OpenWatch-Export-Truncated and one warning log;
// one row fewer is neither flagged nor logged (C-08).
func TestAPI_AuditEvents_ExportTruncationAtCap(t *testing.T) {
	t.Run("api-audit-events-query/AC-30", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		for _, tc := range []struct {
			name      string
			stored    int
			header    string
			warnings  int
			wantCount int
		}{
			{"at_cap", 10000, "true", 1, 10000},
			{"below_cap", 9999, "", 0, 9999},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clearAuditEvents(t, pool)
				seedExportCap(t, pool, tc.stored)

				logs := &lockedBuffer{}
				prev := slog.Default()
				slog.SetDefault(slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
				defer slog.SetDefault(prev)

				sent := time.Now()
				resp, body := exportAs(t, url, auth.RoleAuditor, "format=json&action=fixture.export.cap")
				checkExportHeaders(t, resp, "application/json", "json", sent)
				if got := resp.Header.Get("X-OpenWatch-Export-Truncated"); got != tc.header {
					t.Errorf("X-OpenWatch-Export-Truncated is not %q", tc.header)
				}
				if n := len(exportJSONIDs(t, tc.name, body)); n != tc.wantCount {
					t.Errorf("export has %d events, want %d", n, tc.wantCount)
				}
				warned := 0
				for _, line := range strings.Split(logs.String(), "\n") {
					if strings.Contains(line, "level=WARN") &&
						strings.Contains(line, `msg="audit export truncated at cap"`) &&
						strings.Contains(line, "cap=10000") {
						warned++
					}
				}
				if warned != tc.warnings {
					t.Errorf("%d truncation warnings logged, want %d", warned, tc.warnings)
				}
			})
		}
	})
}
