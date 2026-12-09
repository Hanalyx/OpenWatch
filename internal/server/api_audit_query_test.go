// @spec api-audit-events-query
//
// AC-12 added v1.2.0: TestAPI_AuditEvents_MessageAndResourceFilter

package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// emitSensitiveAuditEvent emits an audit event whose detail contains a
// sensitive field name, exercising the pre-store redaction path. Used by
// AC-10 to verify redactions surface through the query API.
func emitSensitiveAuditEvent(t *testing.T, _ *pgxpool.Pool, corrID string) {
	t.Helper()
	ctx := correlation.Set(context.Background(), corrID)
	detail, _ := json.Marshal(map[string]any{
		"method":   "password",
		"password": "should-be-redacted",
	})
	audit.Emit(ctx, audit.AuthLoginSuccess, audit.Event{
		ActorType: "user",
		ActorID:   "test-user",
		Detail:    detail,
	})
}

// @ac AC-01
// api-audit-events-query/AC-01: GET /audit/events returns up to 50 newest events DESC.
func TestAPI_AuditEvents_DefaultNewestFirst(t *testing.T) {
	t.Run("api-audit-events-query/AC-01", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		// Make a few mutating calls to generate audit events.
		for i := 0; i < 3; i++ {
			body := strings.NewReader(`{"message":"e` + string(rune('A'+i)) + `"}`)
			req, _ := http.NewRequest("POST", url+"/api/v1/diagnostics:echo", body)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Idempotency-Key", "audit-gen-"+string(rune('A'+i)))
			_, _ = http.DefaultClient.Do(req)
		}
		time.Sleep(100 * time.Millisecond) // let writer flush

		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events", auth.RoleAuditor, nil))
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status = %d, want 200", resp.StatusCode)
		}
		var page struct {
			Items []struct {
				Action     string    `json:"action"`
				OccurredAt time.Time `json:"occurred_at"`
			} `json:"items"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&page)
		if len(page.Items) < 3 {
			t.Errorf("items count = %d, want >= 3", len(page.Items))
		}
		// Verify DESC ordering.
		for i := 1; i < len(page.Items); i++ {
			if page.Items[i-1].OccurredAt.Before(page.Items[i].OccurredAt) {
				t.Errorf("items not DESC at index %d: %v < %v",
					i, page.Items[i-1].OccurredAt, page.Items[i].OccurredAt)
			}
		}

		// v1.6.0 concrete cases. Each case clears the table first.
		t.Run("three_events", func(t *testing.T) {
			clearAuditEvents(t, pool)
			seedAuditRows(t, pool,
				storedAuditEvent{ID: fixtureID(101), Action: "fixture.list.default", OccurredAt: fixtureTime(t, "2026-02-01T10:00:00Z")},
				storedAuditEvent{ID: fixtureID(102), Action: "fixture.list.default", OccurredAt: fixtureTime(t, "2026-02-01T11:00:00Z")},
				storedAuditEvent{ID: fixtureID(103), Action: "fixture.list.default", OccurredAt: fixtureTime(t, "2026-02-01T11:00:00Z")},
			)
			items, _ := auditPage(t, url, auth.RoleAuditor, "")
			wantIDsInOrder(t, "three_events", itemIDs(t, "three_events", items),
				[]string{fixtureID(103), fixtureID(102), fixtureID(101)})
		})
		t.Run("sixty_events", func(t *testing.T) {
			clearAuditEvents(t, pool)
			seedAuditRows(t, pool, fixtureRange(1000, 60, fixtureTime(t, "2026-02-01T00:00:00Z"), time.Minute, "fixture.list.default")...)
			items, _ := auditPage(t, url, auth.RoleAuditor, "")
			wantIDsInOrder(t, "sixty_events", itemIDs(t, "sixty_events", items), fixtureIDsDesc(1000, 60, 11))
		})
	})
}

// @ac AC-03
// api-audit-events-query/AC-03: ?limit=500 returns 400 pagination.limit_exceeded.
func TestAPI_AuditEvents_LimitExceeded(t *testing.T) {
	t.Run("api-audit-events-query/AC-03", func(t *testing.T) {
		url, _ := freshAPIServer(t)
		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events?limit=500", auth.RoleAuditor, nil))
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("status = %d, want 400", resp.StatusCode)
		}
		b, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(b), "pagination.limit_exceeded") {
			t.Errorf("body lacks pagination.limit_exceeded: %s", b)
		}

		// v1.6.0 concrete cases: the whole envelope, for both values above
		// the maximum.
		for _, limit := range []string{"201", "500"} {
			t.Run("limit_"+limit, func(t *testing.T) {
				resp, body := fetch(t, asRole(t, "GET", url+"/api/v1/audit/events?limit="+limit, auth.RoleAuditor, nil))
				wantEnvelope(t, "GET /api/v1/audit/events limit="+limit, resp, body,
					http.StatusBadRequest, "pagination.limit_exceeded", "client", nil)
			})
		}
	})
}

// generateEvents writes N audit events via :echo and waits for them to flush.
func generateEvents(t *testing.T, url string, n int, corrPrefix string) {
	t.Helper()
	for i := 0; i < n; i++ {
		body := strings.NewReader(`{"message":"e-` + strings.Repeat("a", 1+i%10) + `"}`)
		req, _ := http.NewRequest("POST", url+"/api/v1/diagnostics:echo", body)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", corrPrefix+"-key-"+string(rune('A'+i)))
		req.Header.Set("X-Correlation-Id", corrPrefix+"-"+string(rune('A'+i)))
		// :echo requires system:read since it was gated. This helper only uses
		// it to seed integration.plugin.executed rows for the query tests
		// below, so an anonymous call would seed authz.permission.denied
		// instead and every filter assertion would fail for the wrong reason.
		req.AddCookie(roleCookies[auth.RoleViewer])
		resp := doReq(t, req)
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	time.Sleep(200 * time.Millisecond) // let writer flush
}

// @ac AC-02
// api-audit-events-query/AC-02: ?limit=10 returns at most 10 events.
func TestAPI_AuditEvents_LimitHonored(t *testing.T) {
	t.Run("api-audit-events-query/AC-02", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		generateEvents(t, url, 15, "limit-test")
		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events?limit=10", auth.RoleAuditor, nil))
		defer resp.Body.Close()
		var page struct {
			Items []map[string]any `json:"items"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&page)
		if len(page.Items) > 10 {
			t.Errorf("items = %d, want <= 10", len(page.Items))
		}

		// v1.6.0 concrete cases on 15 stored events.
		for _, tc := range []struct {
			name  string
			limit string
			want  []string
		}{
			{"limit_10", "10", fixtureIDsDesc(200, 15, 6)},
			{"limit_200", "200", fixtureIDsDesc(200, 15, 1)},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clearAuditEvents(t, pool)
				seedAuditRows(t, pool, fixtureRange(200, 15, fixtureTime(t, "2026-02-02T00:00:00Z"), time.Minute, "fixture.list.limit")...)
				items, _ := auditPage(t, url, auth.RoleAuditor, "limit="+tc.limit)
				wantIDsInOrder(t, tc.name, itemIDs(t, tc.name, items), tc.want)
			})
		}
	})
}

// @ac AC-04
// api-audit-events-query/AC-04: ?action filter returns only matching events.
// Note: spec api-diagnostics-echo says :echo emits diagnostics.test_job_completed,
// but Stage 0 ships with integration.plugin.executed as a placeholder until
// the diagnostics.* code is added to audit/events.yaml. This test filters by
// the action that's actually emitted.
func TestAPI_AuditEvents_ActionFilter(t *testing.T) {
	t.Run("api-audit-events-query/AC-04", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		generateEvents(t, url, 3, "action-test")
		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events?action=integration.plugin.executed", auth.RoleAuditor, nil))
		defer resp.Body.Close()
		var page struct {
			Items []struct {
				Action string `json:"action"`
			} `json:"items"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&page)
		if len(page.Items) == 0 {
			t.Fatal("filtered list is empty; expected at least 1 integration.plugin.executed")
		}
		for _, item := range page.Items {
			if item.Action != "integration.plugin.executed" {
				t.Errorf("got action %q, want only integration.plugin.executed", item.Action)
			}
		}

		// v1.6.0 concrete case: exactly the matching fixtures, newest first.
		t.Run("seeded", func(t *testing.T) {
			clearAuditEvents(t, pool)
			seedAuditRows(t, pool,
				storedAuditEvent{ID: fixtureID(401), Action: "fixture.filter.match", OccurredAt: fixtureTime(t, "2026-05-01T00:01:00Z")},
				storedAuditEvent{ID: fixtureID(402), Action: "fixture.filter.match", OccurredAt: fixtureTime(t, "2026-05-01T00:02:00Z")},
				storedAuditEvent{ID: fixtureID(403), Action: "fixture.filter.other", OccurredAt: fixtureTime(t, "2026-05-01T00:03:00Z")},
			)
			items, _ := auditPage(t, url, auth.RoleAuditor, "action=fixture.filter.match")
			wantIDsInOrder(t, "action filter", itemIDs(t, "action filter", items), []string{fixtureID(402), fixtureID(401)})
		})
	})
}

// @ac AC-05
// api-audit-events-query/AC-05: ?correlation_id filter narrows to that ID.
func TestAPI_AuditEvents_CorrelationIdFilter(t *testing.T) {
	t.Run("api-audit-events-query/AC-05", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		generateEvents(t, url, 3, "corr-test")
		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events?correlation_id=corr-test-A", auth.RoleAuditor, nil))
		defer resp.Body.Close()
		var page struct {
			Items []struct {
				CorrelationID string `json:"correlation_id"`
			} `json:"items"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&page)
		for _, item := range page.Items {
			if item.CorrelationID != "corr-test-A" {
				t.Errorf("correlation_id = %q, want corr-test-A", item.CorrelationID)
			}
		}
		if len(page.Items) < 1 {
			t.Error("expected at least one row for correlation_id=corr-test-A")
		}

		// v1.6.0 concrete case: exactly the matching fixtures, newest first.
		t.Run("seeded", func(t *testing.T) {
			clearAuditEvents(t, pool)
			seedAuditRows(t, pool,
				storedAuditEvent{ID: fixtureID(501), CorrelationID: "fixture-corr-x", Action: "fixture.filter.corr", OccurredAt: fixtureTime(t, "2026-05-02T00:01:00Z")},
				storedAuditEvent{ID: fixtureID(502), CorrelationID: "fixture-corr-x", Action: "fixture.filter.corr", OccurredAt: fixtureTime(t, "2026-05-02T00:02:00Z")},
				storedAuditEvent{ID: fixtureID(503), CorrelationID: "fixture-corr-y", Action: "fixture.filter.corr", OccurredAt: fixtureTime(t, "2026-05-02T00:03:00Z")},
			)
			items, _ := auditPage(t, url, auth.RoleAuditor, "correlation_id=fixture-corr-x")
			wantIDsInOrder(t, "correlation_id filter", itemIDs(t, "correlation_id filter", items), []string{fixtureID(502), fixtureID(501)})
		})
	})
}

// @ac AC-06
// api-audit-events-query/AC-06: ?since and ?until window inclusively on
// since and exclusively on until.
func TestAPI_AuditEvents_TimeWindow(t *testing.T) {
	t.Run("api-audit-events-query/AC-06", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		before := time.Now().UTC()
		generateEvents(t, url, 2, "window-test")
		after := time.Now().UTC()

		// Use ISO-8601 / RFC3339 since both inclusive end (before-1s) and
		// exclusive past (after+1s) bound the generated window.
		sinceParam := before.Add(-1 * time.Second).Format(time.RFC3339)
		untilParam := after.Add(1 * time.Second).Format(time.RFC3339)
		resp := doReq(t, asRole(t, "GET", url+
			"/api/v1/audit/events?since="+sinceParam+"&until="+untilParam, auth.RoleAuditor, nil))
		defer resp.Body.Close()
		var page struct {
			Items []struct {
				OccurredAt time.Time `json:"occurred_at"`
			} `json:"items"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&page)
		for _, item := range page.Items {
			if item.OccurredAt.Before(before.Add(-1 * time.Second)) {
				t.Errorf("event at %v older than since bound", item.OccurredAt)
			}
		}

		// v1.6.0 concrete case: an event at since is in, one at until is
		// out, and one before since is out.
		t.Run("boundaries", func(t *testing.T) {
			clearAuditEvents(t, pool)
			seedAuditRows(t, pool, fixtureRange(600, 4, fixtureTime(t, "2026-05-02T23:00:00Z"), time.Hour, "fixture.filter.window")...)
			items, _ := auditPage(t, url, auth.RoleAuditor, "since=2026-05-03T01:00:00Z&until=2026-05-03T03:00:00Z")
			wantIDsInOrder(t, "time window", itemIDs(t, "time window", items), []string{fixtureID(603), fixtureID(602)})
		})
	})
}

// @ac AC-07
// api-audit-events-query/AC-07: When more rows match than limit, response
// includes non-null next_cursor; follow-up call returns the next page
// with no overlap.
func TestAPI_AuditEvents_CursorPagination(t *testing.T) {
	t.Run("api-audit-events-query/AC-07", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		generateEvents(t, url, 6, "cursor-test")
		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events?limit=3", auth.RoleAuditor, nil))
		defer resp.Body.Close()
		var first struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
			NextCursor *string `json:"next_cursor"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&first)
		if first.NextCursor == nil || *first.NextCursor == "" {
			t.Fatalf("expected non-null next_cursor when more rows exist; got %v", first.NextCursor)
		}
		// Fetch next page.
		resp2 := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events?limit=3&cursor="+*first.NextCursor, auth.RoleAuditor, nil))
		defer resp2.Body.Close()
		var second struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		_ = json.NewDecoder(resp2.Body).Decode(&second)
		firstIDs := map[string]bool{}
		for _, it := range first.Items {
			firstIDs[it.ID] = true
		}
		for _, it := range second.Items {
			if firstIDs[it.ID] {
				t.Errorf("page 2 includes ID %q seen on page 1 (overlap)", it.ID)
			}
		}

		// v1.6.0 concrete case: five stored events, limit=3, then the cursor.
		t.Run("five_events", func(t *testing.T) {
			clearAuditEvents(t, pool)
			seedAuditRows(t, pool, fixtureRange(700, 5, fixtureTime(t, "2026-03-01T00:00:00Z"), time.Minute, "fixture.list.cursor")...)
			items, page := auditPage(t, url, auth.RoleAuditor, "limit=3")
			wantIDsInOrder(t, "first page", itemIDs(t, "first page", items), fixtureIDsDesc(700, 5, 3))
			cursor, ok := page["next_cursor"].(string)
			if !ok || cursor == "" {
				t.Fatalf("first page next_cursor is %s, want a non-empty string", jsonKind(page["next_cursor"]))
			}
			items, _ = auditPage(t, url, auth.RoleAuditor, "limit=3&cursor="+neturl.QueryEscape(cursor))
			wantIDsInOrder(t, "second page", itemIDs(t, "second page", items), fixtureIDsDesc(700, 2, 1))
		})
	})
}

// @ac AC-08
// api-audit-events-query/AC-08: When the returned page contains the last
// matching rows, next_cursor is null.
func TestAPI_AuditEvents_LastPageNullCursor(t *testing.T) {
	t.Run("api-audit-events-query/AC-08", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		generateEvents(t, url, 2, "last-page-test")
		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events?limit=200", auth.RoleAuditor, nil))
		defer resp.Body.Close()
		var page struct {
			NextCursor *string `json:"next_cursor"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&page)
		// With limit 200 and only 2 rows, next_cursor must be null.
		if page.NextCursor != nil && *page.NextCursor != "" {
			t.Errorf("next_cursor = %q, want null on last page", *page.NextCursor)
		}

		// v1.6.0 concrete case: the required key is present and JSON null.
		t.Run("two_events", func(t *testing.T) {
			clearAuditEvents(t, pool)
			seedAuditRows(t, pool, fixtureRange(800, 2, fixtureTime(t, "2026-03-02T00:00:00Z"), time.Minute, "fixture.list.last")...)
			items, page := auditPage(t, url, auth.RoleAuditor, "limit=200")
			wantIDsInOrder(t, "two_events", itemIDs(t, "two_events", items), fixtureIDsDesc(800, 2, 1))
			if page["next_cursor"] != nil {
				t.Errorf("next_cursor is %s, want null", jsonKind(page["next_cursor"]))
			}
		})

		// v1.6.0 (CP bugs/OW-OW-182): a last page that exactly fills the
		// limit also carries next_cursor null, not a cursor to an empty page.
		t.Run("exactly_full", func(t *testing.T) {
			clearAuditEvents(t, pool)
			seedAuditRows(t, pool, fixtureRange(810, 3, fixtureTime(t, "2026-03-02T01:00:00Z"), time.Minute, "fixture.list.full")...)
			items, page := auditPage(t, url, auth.RoleAuditor, "limit=3")
			wantIDsInOrder(t, "exactly_full", itemIDs(t, "exactly_full", items), fixtureIDsDesc(810, 3, 1))
			if page["next_cursor"] != nil {
				t.Errorf("next_cursor is %s, want null; the page holds the last matching events", jsonKind(page["next_cursor"]))
			}
		})
	})
}

// @ac AC-09
// api-audit-events-query/AC-09: Each item carries id, correlation_id,
// action, severity, actor_type, occurred_at, recorded_at, detail,
// redactions.
func TestAPI_AuditEvents_ItemShape(t *testing.T) {
	t.Run("api-audit-events-query/AC-09", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		generateEvents(t, url, 1, "shape-test")
		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events?limit=1", auth.RoleAuditor, nil))
		defer resp.Body.Close()
		var page struct {
			Items []map[string]json.RawMessage `json:"items"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&page)
		if len(page.Items) < 1 {
			t.Fatal("no items returned")
		}
		mustHave := []string{
			"id", "correlation_id", "action", "severity",
			"actor_type", "occurred_at", "recorded_at",
			"detail", "redactions",
		}
		for _, k := range mustHave {
			if _, ok := page.Items[0][k]; !ok {
				t.Errorf("item missing field %q", k)
			}
		}

		// v1.6.0 concrete case: one event with every column set comes back
		// with the stored values and the contract's JSON types.
		t.Run("every_column_set", func(t *testing.T) {
			clearAuditEvents(t, pool)
			occurred := fixtureTime(t, "2026-05-04T05:06:07Z")
			seedAuditRows(t, pool, storedAuditEvent{
				ID: fixtureID(901), CorrelationID: "fixture-corr-shape", Action: "host.deleted",
				Severity: "warning", ActorType: "user", ActorID: "u-0901", ActorLabel: "carol@example.org",
				ResourceType: "host", ResourceID: "res-0901", Detail: []byte(`{"reason":"retired"}`),
				Redactions: []string{"token"}, OccurredAt: occurred,
			})
			items, _ := auditPage(t, url, auth.RoleAuditor, "correlation_id=fixture-corr-shape")
			if len(items) != 1 {
				t.Fatalf("%d items, want 1", len(items))
			}
			it := items[0]
			for _, kv := range [][2]string{
				{"id", fixtureID(901)}, {"correlation_id", "fixture-corr-shape"}, {"action", "host.deleted"},
				{"severity", "warning"}, {"actor_type", "user"},
			} {
				got, ok := it[kv[0]].(string)
				if !ok {
					t.Errorf("item.%s is %s, want a string", kv[0], jsonKind(it[kv[0]]))
				} else if got != kv[1] {
					t.Errorf("item.%s is not %s", kv[0], kv[1])
				}
			}
			if s, ok := it["occurred_at"].(string); !ok {
				t.Errorf("item.occurred_at is %s, want a string", jsonKind(it["occurred_at"]))
			} else if ts, err := time.Parse(time.RFC3339Nano, s); err != nil || !ts.Equal(occurred) {
				t.Errorf("item.occurred_at is not the stored instant 2026-05-04T05:06:07Z")
			}
			if s, ok := it["recorded_at"].(string); !ok {
				t.Errorf("item.recorded_at is %s, want a string", jsonKind(it["recorded_at"]))
			} else if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
				t.Errorf("item.recorded_at is not an RFC 3339 date-time")
			}
			if d, ok := it["detail"].(map[string]any); !ok {
				t.Errorf("item.detail is %s, want an object", jsonKind(it["detail"]))
			} else if len(d) != 1 || d["reason"] != "retired" {
				t.Errorf("item.detail has %d keys, want exactly reason: retired", len(d))
			}
			if r, ok := it["redactions"].([]any); !ok {
				t.Errorf("item.redactions is %s, want an array", jsonKind(it["redactions"]))
			} else if len(r) != 1 || r[0] != "token" {
				t.Errorf("item.redactions has %d entries, want exactly [token]", len(r))
			}
		})
	})
}

// @ac AC-10
// api-audit-events-query/AC-10: Stored detail with redacted fields shows
// "<REDACTED>" placeholders; redactions lists the scrubbed names. Asserts
// the writer's pre-store redaction surfaces in the query response.
func TestAPI_AuditEvents_RedactionVisible(t *testing.T) {
	t.Run("api-audit-events-query/AC-10", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		// Insert a row with a sensitive detail field. Bypass :echo because
		// it does not emit secrets — write directly through audit.Emit.
		emitSensitiveAuditEvent(t, pool, "redaction-test-corr")
		time.Sleep(150 * time.Millisecond)

		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events?correlation_id=redaction-test-corr", auth.RoleAuditor, nil))
		defer resp.Body.Close()
		var page struct {
			Items []struct {
				Detail     map[string]any `json:"detail"`
				Redactions []string       `json:"redactions"`
			} `json:"items"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&page)
		if len(page.Items) < 1 {
			t.Fatal("no items for redaction-test-corr")
		}
		item := page.Items[0]
		if v, ok := item.Detail["password"]; !ok || v != "<REDACTED>" {
			t.Errorf("detail.password = %v, want '<REDACTED>'", v)
		}
		found := false
		for _, r := range item.Redactions {
			if r == "password" {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("redactions = %v, want to include 'password'", item.Redactions)
		}

		// v1.6.0: exactly one item, the other detail key unchanged,
		// redactions exactly [password], and the secret nowhere in the body.
		t.Run("exact_values", func(t *testing.T) {
			resp, body := fetch(t, asRole(t, "GET", url+"/api/v1/audit/events?correlation_id=redaction-test-corr", auth.RoleAuditor, nil))
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /api/v1/audit/events status = %d, want 200", resp.StatusCode)
			}
			if strings.Contains(string(body), "should-be-redacted") {
				t.Errorf("the response body carries the secret detail value")
			}
			items, _ := auditPage(t, url, auth.RoleAuditor, "correlation_id=redaction-test-corr")
			if len(items) != 1 {
				t.Fatalf("%d items, want 1", len(items))
			}
			d, ok := items[0]["detail"].(map[string]any)
			if !ok {
				t.Fatalf("item.detail is %s, want an object", jsonKind(items[0]["detail"]))
			}
			if len(d) != 2 {
				t.Errorf("item.detail has %d keys, want 2 (method, password)", len(d))
			}
			if d["method"] != "password" {
				t.Errorf("item.detail.method is not the unchanged value password")
			}
			if d["password"] != "<REDACTED>" {
				t.Errorf("item.detail.password is not <REDACTED>")
			}
			r, ok := items[0]["redactions"].([]any)
			if !ok {
				t.Fatalf("item.redactions is %s, want an array", jsonKind(items[0]["redactions"]))
			}
			if len(r) != 1 || r[0] != "password" {
				t.Errorf("item.redactions has %d entries, want exactly [password]", len(r))
			}
		})
	})
}

// @ac AC-11
// AC-11: the audit trail is security-sensitive — an anonymous caller gets
// 403 with no events; an authenticated caller holding audit:read gets 200.
// Regression guard for the pre-release finding where GetAuditEvents had no
// authorization at all (anonymous full-trail disclosure).
func TestAPI_AuditEvents_RequiresAuditRead(t *testing.T) {
	t.Run("api-audit-events-query/AC-11", func(t *testing.T) {
		url, _ := freshAPIServer(t)

		// Anonymous → 403, and no event body leaks.
		anon := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events", "", nil))
		defer anon.Body.Close()
		if anon.StatusCode != http.StatusUnauthorized {
			t.Fatalf("anonymous GET /audit/events = %d, want 401", anon.StatusCode)
		}
		body, _ := io.ReadAll(anon.Body)
		if strings.Contains(string(body), "\"items\"") {
			t.Errorf("anonymous response leaked an events list: %s", string(body))
		}

		// Authenticated with audit:read → 200.
		ok := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events", auth.RoleAuditor, nil))
		defer ok.Body.Close()
		if ok.StatusCode != http.StatusOK {
			t.Errorf("auditor GET /audit/events = %d, want 200", ok.StatusCode)
		}

		// v1.6.0: the whole 401 envelope, naming audit:read, and no items.
		t.Run("anonymous_envelope", func(t *testing.T) {
			resp, body := fetch(t, asRole(t, "GET", url+"/api/v1/audit/events", "", nil))
			wantEnvelope(t, "anonymous GET /api/v1/audit/events", resp, body,
				http.StatusUnauthorized, "auth.required", "client", map[string]string{"required_permission": "audit:read"})
		})
	})
}

// @ac AC-12
// api-audit-events-query/AC-12 (v1.2.0): each item carries a readable
// `message` built by activity.FormatAudit, plus actor_label; and the
// resource_type/resource_id filters scope to one resource's audit trail.
func TestAPI_AuditEvents_MessageAndResourceFilter(t *testing.T) {
	t.Run("api-audit-events-query/AC-12", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		ctx := context.Background()
		hostA := uuid.Must(uuid.NewV7()).String()
		hostB := uuid.Must(uuid.NewV7()).String()
		// Seed two host.created events for different resource_ids.
		for _, res := range []string{hostA, hostB} {
			id := uuid.Must(uuid.NewV7())
			if _, err := pool.Exec(ctx,
				`INSERT INTO audit_events
				   (id, correlation_id, actor_type, actor_label, action,
				    resource_type, resource_id, severity, occurred_at)
				 VALUES ($1,'corr-msg','user','alice@example.com','host.created','host',$2,'info',now())`,
				id, res); err != nil {
				t.Fatalf("seed audit event: %v", err)
			}
		}

		// Unfiltered: the message is the readable sentence, not the raw code.
		all := getAuditPage(t, url, "")
		var sawReadable bool
		for _, it := range all {
			if it.Action == "host.created" {
				if it.Message != "alice@example.com created a host" {
					t.Errorf("message = %q, want %q", it.Message, "alice@example.com created a host")
				}
				if it.Message == it.Action {
					t.Errorf("message is the raw action code %q", it.Action)
				}
				if it.ActorLabel != "alice@example.com" {
					t.Errorf("actor_label = %q, want alice@example.com", it.ActorLabel)
				}
				sawReadable = true
			}
		}
		if !sawReadable {
			t.Fatal("no host.created event found in unfiltered list")
		}

		// resource filter scopes to hostA only.
		scoped := getAuditPage(t, url, "?resource_type=host&resource_id="+hostA)
		if len(scoped) == 0 {
			t.Fatal("resource-filtered list is empty; want hostA's event")
		}
		for _, it := range scoped {
			if it.ResourceID != hostA {
				t.Errorf("resource_id = %q, want only %q (hostB leaked)", it.ResourceID, hostA)
			}
		}

		// v1.6.0 concrete cases, one stored event each, differing in actor
		// and action. The resource-filter assertions above are AC-22's
		// promise, tested exactly in TestAPI_AuditEvents_ListResourceFilters.
		for _, tc := range []struct {
			name, id, label, action, resType, at, want string
		}{
			{"alice_host_created", fixtureID(1201), "alice@example.com", "host.created", "host", "2026-05-05T00:01:00Z", "alice@example.com created a host"},
			{"bob_credential_updated", fixtureID(1202), "bob@example.org", "credential.updated", "credential", "2026-05-05T00:02:00Z", "bob@example.org updated a credential"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				clearAuditEvents(t, pool)
				seedAuditRows(t, pool, storedAuditEvent{
					ID: tc.id, ActorType: "user", ActorLabel: tc.label, Action: tc.action,
					ResourceType: tc.resType, OccurredAt: fixtureTime(t, tc.at),
				})
				items, _ := auditPage(t, url, auth.RoleAuditor, "")
				wantIDsInOrder(t, tc.name, itemIDs(t, tc.name, items), []string{tc.id})
				if len(items) != 1 {
					return
				}
				if msg, ok := items[0]["message"].(string); !ok {
					t.Errorf("item.message is %s, want a string", jsonKind(items[0]["message"]))
				} else if msg != tc.want {
					t.Errorf("item.message is not %q", tc.want)
				}
				if label, ok := items[0]["actor_label"].(string); !ok {
					t.Errorf("item.actor_label is %s, want a string", jsonKind(items[0]["actor_label"]))
				} else if label != tc.label {
					t.Errorf("item.actor_label is not %s", tc.label)
				}
			})
		}
	})
}

type auditItem struct {
	Action     string `json:"action"`
	Message    string `json:"message"`
	ActorLabel string `json:"actor_label"`
	ResourceID string `json:"resource_id"`
}

func getAuditPage(t *testing.T, url, query string) []auditItem {
	t.Helper()
	resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events"+query, auth.RoleAuditor, nil))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	var page struct {
		Items []auditItem `json:"items"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&page); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return page.Items
}

// @ac AC-19
// api-audit-events-query/AC-19 (v1.3.0, AC-13 through 1.5.0): the export
// endpoint streams the filtered trail as a CSV (default) or JSON attachment
// with the readable message column, scoped by the resource filters, and
// denies an anonymous caller.
func TestAPI_AuditEvents_Export(t *testing.T) {
	t.Run("api-audit-events-query/AC-19", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		ctx := context.Background()
		host := uuid.Must(uuid.NewV7()).String()
		other := uuid.Must(uuid.NewV7()).String()
		for _, res := range []string{host, other} {
			id := uuid.Must(uuid.NewV7())
			if _, err := pool.Exec(ctx,
				`INSERT INTO audit_events
				   (id, correlation_id, actor_type, actor_label, action,
				    resource_type, resource_id, severity, occurred_at)
				 VALUES ($1,'corr-exp','user','alice@example.com','host.created','host',$2,'info',now())`,
				id, res); err != nil {
				t.Fatalf("seed audit event: %v", err)
			}
		}
		// A formula-injection attempt in actor_label must be neutralized in
		// the CSV (CWE-1236, AC-14) — the cell renders as text, not a formula.
		evilID := uuid.Must(uuid.NewV7())
		if _, err := pool.Exec(ctx,
			`INSERT INTO audit_events
			   (id, correlation_id, actor_type, actor_label, action, severity, occurred_at)
			 VALUES ($1,'corr-exp','user','=danger','auth.login.success','info',now())`,
			evilID); err != nil {
			t.Fatalf("seed injection event: %v", err)
		}

		// CSV (default): attachment, header row, readable message cell.
		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events/export", auth.RoleAuditor, nil))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("csv export status = %d, want 200", resp.StatusCode)
		}
		if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/csv") {
			t.Errorf("Content-Type = %q, want text/csv", ct)
		}
		if cd := resp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment") {
			t.Errorf("Content-Disposition = %q, want attachment", cd)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		csvText := string(body)
		if !strings.HasPrefix(csvText, "occurred_at,action,message,severity,actor_type,actor_label,actor_id,resource_type,resource_id,correlation_id") {
			t.Errorf("csv header missing/wrong: %q", strings.SplitN(csvText, "\n", 2)[0])
		}
		if !strings.Contains(csvText, "alice@example.com created a host") {
			t.Errorf("csv body lacks the readable message; got:\n%s", csvText)
		}
		if strings.Contains(csvText, ",host.created,host.created,") {
			t.Errorf("message cell duplicated the raw action code")
		}
		// Formula injection neutralized: the actor_label cell renders as the
		// quote-prefixed literal '=danger, never a bare =danger formula cell.
		if !strings.Contains(csvText, "'=danger") {
			t.Errorf("CSV did not neutralize the '=danger' formula-injection cell; got:\n%s", csvText)
		}
		if strings.Contains(csvText, ",=danger") {
			t.Errorf("CSV contains a bare formula cell ',=danger' (formula injection not neutralized)")
		}

		// JSON format.
		jresp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events/export?format=json", auth.RoleAuditor, nil))
		if ct := jresp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Errorf("json Content-Type = %q, want application/json", ct)
		}
		var arr []map[string]any
		_ = json.NewDecoder(jresp.Body).Decode(&arr)
		jresp.Body.Close()
		if len(arr) < 2 {
			t.Errorf("json export len = %d, want >= 2", len(arr))
		}

		// resource filter scopes the export to one host.
		fresp := doReq(t, asRole(t, "GET",
			url+"/api/v1/audit/events/export?resource_type=host&resource_id="+host, auth.RoleAuditor, nil))
		fbody, _ := io.ReadAll(fresp.Body)
		fresp.Body.Close()
		if strings.Contains(string(fbody), other) {
			t.Errorf("resource-filtered export leaked the other resource_id %s", other)
		}
		if !strings.Contains(string(fbody), host) {
			t.Errorf("resource-filtered export missing the requested host %s", host)
		}

		// Anonymous is denied before any export.
		an := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events/export", "", nil))
		an.Body.Close()
		if an.StatusCode != http.StatusUnauthorized && an.StatusCode != http.StatusForbidden {
			t.Errorf("anonymous export status = %d, want 401/403", an.StatusCode)
		}

		// v1.6.0 concrete case for AC-19: no format parameter gives CSV,
		// and every cell of the one data row is the stored value. The
		// formula, JSON, resource-filter and anonymous checks above are
		// AC-23, AC-13, AC-24 and AC-25, each with its own test.
		t.Run("default_csv_every_cell", func(t *testing.T) {
			clearAuditEvents(t, pool)
			occurred := fixtureTime(t, "2026-05-10T00:01:00Z")
			seedAuditRows(t, pool, storedAuditEvent{
				ID: fixtureID(1901), CorrelationID: "fixture-corr-1901", Action: "host.created",
				Severity: "info", ActorType: "user", ActorLabel: "alice@example.com", ActorID: "u-1901",
				ResourceType: "host", ResourceID: "res-1901", OccurredAt: occurred,
			})
			sent := time.Now()
			resp, body := exportAs(t, url, auth.RoleAuditor, "correlation_id=fixture-corr-1901")
			checkExportHeaders(t, resp, "text/csv", "csv", sent)
			if ct := resp.Header.Get("Content-Type"); ct != "text/csv; charset=utf-8" {
				t.Errorf("Content-Type is not exactly text/csv; charset=utf-8")
			}
			rows := exportCSVRows(t, "default export", body)
			if len(rows) != 1 {
				t.Fatalf("CSV has %d data rows, want 1", len(rows))
			}
			row := rows[0]
			if ts, err := time.Parse(time.RFC3339, row[0]); err != nil || !ts.Equal(occurred) {
				t.Errorf("occurred_at cell is not the stored instant 2026-05-10T00:01:00Z")
			}
			want := []string{"", "host.created", "alice@example.com created a host", "info", "user",
				"alice@example.com", "u-1901", "host", "res-1901", "fixture-corr-1901"}
			for i := 1; i < len(want); i++ {
				if row[i] != want[i] {
					t.Errorf("%s cell is not %q", exportCSVColumns[i], want[i])
				}
			}
		})
	})
}

// @ac AC-15
// api-audit-events-query/AC-15 (v1.3.1): the audit list cursor MUST NOT drop
// rows sharing the boundary occurred_at. Seed 4 events at one instant, page
// with limit=2, and assert all 4 distinct ids appear across pages.
func TestAPI_AuditEvents_CursorBoundaryTie(t *testing.T) {
	t.Run("api-audit-events-query/AC-15", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		ctx := context.Background()
		ts := time.Now().UTC().Truncate(time.Millisecond)
		for i := 0; i < 4; i++ {
			id := uuid.Must(uuid.NewV7())
			if _, err := pool.Exec(ctx,
				`INSERT INTO audit_events (id, correlation_id, actor_type, action, severity, occurred_at)
				 VALUES ($1,'corr-tie','system','system.startup','info',$2)`,
				id, ts); err != nil {
				t.Fatalf("seed audit %d: %v", i, err)
			}
		}
		seen := map[string]int{}
		cursor := ""
		for page := 0; page < 6; page++ {
			q := "?limit=2"
			if cursor != "" {
				q += "&cursor=" + neturl.QueryEscape(cursor)
			}
			resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events"+q, auth.RoleAuditor, nil))
			var pg struct {
				Items []struct {
					ID string `json:"id"`
				} `json:"items"`
				NextCursor *string `json:"next_cursor"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&pg)
			resp.Body.Close()
			for _, it := range pg.Items {
				seen[it.ID]++
			}
			if pg.NextCursor == nil || *pg.NextCursor == "" {
				break
			}
			// v1.6.0: the cursor is "<RFC3339Nano occurred_at>|<id>" of
			// this page's last item (C-02).
			tsPart, idPart, found := strings.Cut(*pg.NextCursor, "|")
			if !found {
				t.Errorf("page %d next_cursor has no | separator", page)
			} else {
				cts, err := time.Parse(time.RFC3339Nano, tsPart)
				if err != nil {
					t.Errorf("page %d next_cursor time part is not RFC 3339", page)
				} else if !cts.Equal(ts) {
					t.Errorf("page %d next_cursor time part is not the shared instant", page)
				}
				if n := len(pg.Items); n == 0 || idPart != pg.Items[n-1].ID {
					t.Errorf("page %d next_cursor id part is not the last item's id", page)
				}
			}
			cursor = *pg.NextCursor
		}
		if len(seen) != 4 {
			t.Errorf("distinct audit rows across pages = %d, want 4 (boundary-tie row dropped)", len(seen))
		}
		for id, n := range seen {
			if n != 1 {
				t.Errorf("row %s seen %d times, want 1", id, n)
			}
		}
	})
}

// @ac AC-16
// AC-16: export is gated on audit:export independently of reading. ops_lead
// holds audit:read and not audit:export: list 200, export 403 naming
// audit:export. auditor holds both: 200 and 200.
func TestAPI_AuditEvents_ExportRequiresAuditExport(t *testing.T) {
	t.Run("api-audit-events-query/AC-16", func(t *testing.T) {
		url, _ := freshAPIServer(t)

		list := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events", auth.RoleOpsLead, nil))
		list.Body.Close()
		if list.StatusCode != http.StatusOK {
			t.Errorf("ops_lead GET /audit/events = %d, want 200 (audit:read is unchanged)", list.StatusCode)
		}

		exp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events/export", auth.RoleOpsLead, nil))
		body := readBody(t, exp)
		if exp.StatusCode != http.StatusForbidden {
			t.Fatalf("ops_lead GET /audit/events/export = %d, want 403; body=%s", exp.StatusCode, body)
		}
		if !strings.Contains(body, `"authz.permission_denied"`) || !strings.Contains(body, `"required_permission":"audit:export"`) {
			t.Errorf("403 body must name authz.permission_denied and audit:export; got %s", body)
		}

		for _, role := range []auth.RoleID{auth.RoleAuditor, auth.RoleSecurityAdmin, auth.RoleAdmin} {
			ok := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events/export", role, nil))
			ok.Body.Close()
			if ok.StatusCode != http.StatusOK {
				t.Errorf("%s GET /audit/events/export = %d, want 200 (holds audit:export)", role, ok.StatusCode)
			}
		}
		viewer := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events/export", auth.RoleViewer, nil))
		viewer.Body.Close()
		if viewer.StatusCode != http.StatusForbidden {
			t.Errorf("viewer GET /audit/events/export = %d, want 403", viewer.StatusCode)
		}

		// v1.6.0: the whole 403 envelope for both roles without
		// audit:export, and no attachment. The 200 outcomes above are
		// AC-20 (list) and AC-21 (export).
		for _, role := range []auth.RoleID{auth.RoleOpsLead, auth.RoleViewer} {
			t.Run(string(role)+"_envelope", func(t *testing.T) {
				resp, body := exportAs(t, url, role, "")
				noAttachment(t, string(role), resp)
				wantEnvelope(t, string(role)+" GET /api/v1/audit/events/export", resp, body,
					http.StatusForbidden, "authz.permission_denied", "policy", map[string]string{"required_permission": "audit:export"})
			})
		}
	})
}

// @ac AC-17
// api-audit-events-query/AC-17 (v1.5.0): the export takes every filter the
// list takes, correlation_id included, and refuses a filter it does not
// declare instead of silently exporting everything. The list endpoint keeps
// its lenient behavior, so the strictness is confined to the export.
func TestAPI_AuditEvents_ExportFilterParityAndNoSilentWidening(t *testing.T) {
	t.Run("api-audit-events-query/AC-17", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		ctx := context.Background()
		seed := func(corr string) {
			t.Helper()
			id := uuid.Must(uuid.NewV7())
			if _, err := pool.Exec(ctx,
				`INSERT INTO audit_events
				   (id, correlation_id, actor_type, actor_label, action, severity, occurred_at)
				 VALUES ($1,$2,'user','alice@example.com','host.created','info',now())`,
				id, corr); err != nil {
				t.Fatalf("seed audit event: %v", err)
			}
		}
		seed("corr-a")
		seed("corr-a")
		seed("corr-b")

		// correlation_id narrows the export in both formats.
		resp := doReq(t, asRole(t, "GET", url+"/api/v1/audit/events/export?format=json&correlation_id=corr-a", auth.RoleAuditor, nil))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("json export status = %d, want 200", resp.StatusCode)
		}
		var events []map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&events); err != nil {
			t.Fatalf("decode json export: %v", err)
		}
		resp.Body.Close()
		if len(events) != 2 {
			t.Fatalf("json export rows = %d, want 2 (corr-a only)", len(events))
		}
		for _, ev := range events {
			if ev["correlation_id"] != "corr-a" {
				t.Errorf("json export leaked correlation_id %v", ev["correlation_id"])
			}
		}
		resp = doReq(t, asRole(t, "GET", url+"/api/v1/audit/events/export?correlation_id=corr-b", auth.RoleAuditor, nil))
		raw, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("csv export status = %d, want 200", resp.StatusCode)
		}
		if lines := strings.Count(strings.TrimSpace(string(raw)), "\n"); lines != 1 {
			t.Errorf("csv export data rows = %d, want 1 (corr-b only); body=%q", lines, raw)
		}

		// A misspelled filter is refused, and nothing is exported.
		resp = doReq(t, asRole(t, "GET", url+"/api/v1/audit/events/export?correlation_id=corr-a&actr_type=user", auth.RoleAuditor, nil))
		raw, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("misspelled filter status = %d, want 400; body=%q", resp.StatusCode, raw)
		}
		if resp.Header.Get("Content-Disposition") != "" {
			t.Errorf("a refused export must not set Content-Disposition")
		}
		var env struct {
			Error struct {
				Code         string `json:"code"`
				HumanMessage string `json:"human_message"`
			} `json:"error"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			t.Fatalf("400 body is not the envelope: %v; body=%q", err, raw)
		}
		if env.Error.Code != "request.unknown_parameter" || !strings.Contains(env.Error.HumanMessage, "actr_type") {
			t.Errorf("envelope = %+v, want request.unknown_parameter naming actr_type", env.Error)
		}

		// The list endpoint keeps ignoring an unknown parameter.
		resp = doReq(t, asRole(t, "GET", url+"/api/v1/audit/events?actr_type=user", auth.RoleAuditor, nil))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("list with unknown parameter status = %d, want 200 (lenient)", resp.StatusCode)
		}

		// v1.6.0 concrete cases on fixed fixtures. The refusal and the
		// lenient list above are AC-27 and AC-28, tested in
		// TestAPI_AuditEvents_ExportRefusesUndeclaredParameter and
		// TestAPI_AuditEvents_ListIgnoresUndeclaredParameter.
		clearAuditEvents(t, pool)
		seedAuditRows(t, pool,
			storedAuditEvent{ID: fixtureID(1701), CorrelationID: "fixture-corr-a", ActorType: "user", Action: "fixture.export.parity", OccurredAt: fixtureTime(t, "2026-05-11T00:01:00Z")},
			storedAuditEvent{ID: fixtureID(1702), CorrelationID: "fixture-corr-a", ActorType: "system", Action: "fixture.export.parity", OccurredAt: fixtureTime(t, "2026-05-11T00:02:00Z")},
			storedAuditEvent{ID: fixtureID(1703), CorrelationID: "fixture-corr-b", ActorType: "user", Action: "fixture.export.parity", OccurredAt: fixtureTime(t, "2026-05-11T00:03:00Z")},
		)
		for _, tc := range []struct {
			name, query string
			want        []string
		}{
			{"correlation_id_json", "format=json&correlation_id=fixture-corr-a", []string{fixtureID(1702), fixtureID(1701)}},
			{"actor_type_json", "format=json&actor_type=user", []string{fixtureID(1703), fixtureID(1701)}},
			{"since_until_json", "format=json&since=2026-05-11T00:02:00Z&until=2026-05-11T00:03:00Z", []string{fixtureID(1702)}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sent := time.Now()
				resp, body := exportAs(t, url, auth.RoleAuditor, tc.query)
				checkExportHeaders(t, resp, "application/json", "json", sent)
				wantIDsInOrder(t, tc.name, exportJSONIDs(t, tc.name, body), tc.want)
			})
		}
		t.Run("correlation_id_csv", func(t *testing.T) {
			sent := time.Now()
			resp, body := exportAs(t, url, auth.RoleAuditor, "format=csv&correlation_id=fixture-corr-b")
			checkExportHeaders(t, resp, "text/csv", "csv", sent)
			rows := exportCSVRows(t, "correlation_id_csv", body)
			if len(rows) != 1 {
				t.Fatalf("CSV has %d data rows, want 1 (fixture 1703)", len(rows))
			}
			if rows[0][9] != "fixture-corr-b" {
				t.Errorf("correlation_id cell is not fixture-corr-b")
			}
			if ts, err := time.Parse(time.RFC3339, rows[0][0]); err != nil || !ts.Equal(fixtureTime(t, "2026-05-11T00:03:00Z")) {
				t.Errorf("occurred_at cell is not fixture 1703's instant")
			}
		})
	})
}

// @ac AC-27
// auditExportParams must equal the query parameters getAuditEventsExport
// declares, or the unknown-parameter guard would reject a declared filter
// or admit an undeclared one. Read from the contract, not remembered.
// Bound to AC-17 through 1.5.0; AC-27 holds the refusal from 1.6.0.
func TestAPI_AuditEvents_ExportParamGuardMatchesContract(t *testing.T) {
	t.Run("api-audit-events-query/AC-27", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "api", "openapi.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		doc := string(raw)
		start := strings.Index(doc, "  /api/v1/audit/events/export:")
		if start < 0 {
			t.Fatal("export path not found in api/openapi.yaml")
		}
		end := strings.Index(doc[start:], "      responses:")
		block := doc[start : start+end]
		declared := map[string]struct{}{}
		for _, line := range strings.Split(block, "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "- name: ") {
				declared[strings.TrimPrefix(line, "- name: ")] = struct{}{}
			}
		}
		if len(declared) == 0 {
			t.Fatal("no query parameters parsed from the export operation")
		}
		for name := range declared {
			if _, ok := auditExportParams[name]; !ok {
				t.Errorf("contract declares %q but auditExportParams would reject it", name)
			}
		}
		for name := range auditExportParams {
			if _, ok := declared[name]; !ok {
				t.Errorf("auditExportParams admits %q which the contract does not declare", name)
			}
		}
	})
}
