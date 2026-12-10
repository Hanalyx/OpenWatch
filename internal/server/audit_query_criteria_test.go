// @spec api-audit-events-query

package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	neturl "net/url"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/google/uuid"
)

// @ac AC-26
// api-audit-events-query/AC-26 (v1.6.0): a cursor that is not the compound
// form is not applied. The response is the page a request without a cursor
// gets, never a page cut by a timestamp-only predicate (C-02).
func TestAPI_AuditEvents_NonCompoundCursorNotApplied(t *testing.T) {
	t.Run("api-audit-events-query/AC-26", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		clearAuditEvents(t, pool)
		// Fixtures 2601, 2602, 2603 at 2026-04-01T00:00, 00:01, 00:02.
		seedAuditRows(t, pool, fixtureRange(2600, 3, fixtureTime(t, "2026-03-31T23:59:00Z"), time.Minute, "fixture.list.legacy")...)
		for _, tc := range []struct{ name, cursor string }{
			// Applied as a timestamp, this would return 2602 and 2601.
			{"legacy_timestamp", "2026-04-01T00:01:30Z"},
			{"malformed", "nonsense"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				items, page := auditPage(t, url, auth.RoleAuditor, "limit=2&cursor="+neturl.QueryEscape(tc.cursor))
				wantIDsInOrder(t, tc.name, itemIDs(t, tc.name, items), fixtureIDsDesc(2600, 3, 2))
				if c, ok := page["next_cursor"].(string); !ok || c == "" {
					t.Errorf("%s: next_cursor is %s, want a non-empty string", tc.name, jsonKind(page["next_cursor"]))
				}
			})
		}
	})
}

// @ac AC-29
// api-audit-events-query/AC-29 (v1.6.0): the audit routes accept GET only;
// any other method gets 405 request.method_not_allowed (C-01).
func TestAPI_AuditEvents_GetOnly(t *testing.T) {
	t.Run("api-audit-events-query/AC-29", func(t *testing.T) {
		url, _ := freshAPIServer(t)
		for _, tc := range []struct{ name, method, path string }{
			{"post_list", "POST", "/api/v1/audit/events"},
			{"delete_list", "DELETE", "/api/v1/audit/events"},
			{"post_export", "POST", "/api/v1/audit/events/export"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				resp, body := fetch(t, asRole(t, tc.method, url+tc.path, auth.RoleAuditor, map[string]any{}))
				wantEnvelope(t, tc.method+" "+tc.path, resp, body,
					http.StatusMethodNotAllowed, "request.method_not_allowed", "client", nil)
			})
		}
	})
}

// @ac AC-22
// api-audit-events-query/AC-22 (v1.6.0, split from AC-12): resource_type
// and resource_id each narrow the list, and together they are ANDed (C-07).
func TestAPI_AuditEvents_ListResourceFilters(t *testing.T) {
	t.Run("api-audit-events-query/AC-22", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		clearAuditEvents(t, pool)
		seedAuditRows(t, pool,
			storedAuditEvent{ID: fixtureID(2201), Action: "fixture.resource", ResourceType: "host", ResourceID: "res-a", OccurredAt: fixtureTime(t, "2026-05-06T00:01:00Z")},
			storedAuditEvent{ID: fixtureID(2202), Action: "fixture.resource", ResourceType: "host", ResourceID: "res-b", OccurredAt: fixtureTime(t, "2026-05-06T00:02:00Z")},
			storedAuditEvent{ID: fixtureID(2203), Action: "fixture.resource", ResourceType: "credential", ResourceID: "res-a", OccurredAt: fixtureTime(t, "2026-05-06T00:03:00Z")},
		)
		for _, tc := range []struct {
			name, query string
			want        []string
		}{
			{"type_and_id", "resource_type=host&resource_id=res-a", []string{fixtureID(2201)}},
			{"id_only", "resource_id=res-a", []string{fixtureID(2203), fixtureID(2201)}},
			{"type_only", "resource_type=host", []string{fixtureID(2202), fixtureID(2201)}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				items, _ := auditPage(t, url, auth.RoleAuditor, tc.query)
				wantIDsInOrder(t, tc.name, itemIDs(t, tc.name, items), tc.want)
			})
		}
	})
}

// @ac AC-20
// api-audit-events-query/AC-20 (v1.6.0, split from AC-11): every built-in
// role holds audit:read, and each gets 200 with the stored event (C-06).
func TestAPI_AuditEvents_ListAllowedForAuditReadRoles(t *testing.T) {
	t.Run("api-audit-events-query/AC-20", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		clearAuditEvents(t, pool)
		seedAuditRows(t, pool, storedAuditEvent{ID: fixtureID(2001), Action: "fixture.access.read", OccurredAt: fixtureTime(t, "2026-05-07T00:01:00Z")})
		for _, role := range []auth.RoleID{auth.RoleViewer, auth.RoleAuditor, auth.RoleOpsLead, auth.RoleSecurityAdmin, auth.RoleAdmin} {
			t.Run(string(role), func(t *testing.T) {
				items, _ := auditPage(t, url, role, "")
				wantIDsInOrder(t, string(role), itemIDs(t, string(role), items), []string{fixtureID(2001)})
			})
		}
	})
}

// @ac AC-31
// api-audit-events-query/AC-31 (v1.6.0): an authenticated caller whose only
// role lacks audit:read gets 403 naming audit:read and no events (C-06).
func TestAPI_AuditEvents_ListDeniedWithoutAuditRead(t *testing.T) {
	t.Run("api-audit-events-query/AC-31", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		createCustomRole(t, url, "audit_blind", []string{"host:read"})
		created := createUser(t, url, "auditblind")
		uid := uuid.MustParse(responseID(t, "created user", created, "id"))
		assignRole(t, url, uid, "audit_blind")
		cookie := sessionCookieFor(t, pool, uid)

		clearAuditEvents(t, pool)
		seedAuditRows(t, pool, storedAuditEvent{ID: fixtureID(3101), Action: "fixture.access.denied", OccurredAt: fixtureTime(t, "2026-05-08T00:01:00Z")})

		req, err := http.NewRequest("GET", url+"/api/v1/audit/events", nil)
		if err != nil {
			t.Fatalf("building GET /api/v1/audit/events failed")
		}
		req.AddCookie(cookie)
		resp, body := fetch(t, req)
		wantEnvelope(t, "GET /api/v1/audit/events without audit:read", resp, body,
			http.StatusForbidden, "authz.permission_denied", "policy", map[string]string{"required_permission": "audit:read"})
	})
}

// @ac AC-32
// api-audit-events-query/AC-32 (v1.6.0, CP bugs/OW-OW-180): a limit below 1
// gets a 400 envelope. limit=0 used to panic the handler, and the client
// got a closed connection with no response at all.
func TestAPI_AuditEvents_LimitBelowOneRejected(t *testing.T) {
	t.Run("api-audit-events-query/AC-32", func(t *testing.T) {
		url, _ := freshAPIServer(t)
		for _, tc := range []struct{ name, limit string }{
			{"limit_0", "0"},
			{"limit_negative", "-1"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				what := "GET /api/v1/audit/events limit=" + tc.limit
				req := asRole(t, "GET", url+"/api/v1/audit/events?limit="+tc.limit, auth.RoleAuditor, nil)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatalf("%s: no HTTP response; the connection closed without one", what)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("%s: reading the body failed", what)
				}
				wantEnvelope(t, what, resp, body, http.StatusBadRequest, "pagination.limit_exceeded", "client", nil)
				env, _ := decodeAuditObject(t, what, body)["error"].(map[string]any)
				if hm, _ := env["human_message"].(string); hm != "limit must be between 1 and 200" {
					t.Errorf("%s: error.human_message is not \"limit must be between 1 and 200\"", what)
				}
			})
		}
	})
}

// emitAuditEventSync writes one event through the audit writer's own
// redact-then-insert path and returns once the row is committed.
func emitAuditEventSync(t *testing.T, corrID string, code audit.Code, ev audit.Event) {
	t.Helper()
	if err := audit.EmitSync(correlation.Set(context.Background(), corrID), code, ev); err != nil {
		t.Fatalf("audit.EmitSync for %s failed", corrID)
	}
}

// @ac AC-33
// api-audit-events-query/AC-33 (v1.6.0, spec correction reported with
// OW-88): an event that recorded no detail comes back without a detail key,
// not with detail null or {}, and with the other C-05 fields present.
func TestAPI_AuditEvents_ItemWithoutDetailOmitsKey(t *testing.T) {
	t.Run("api-audit-events-query/AC-33", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		clearAuditEvents(t, pool)
		emitAuditEventSync(t, "fixture-corr-nodetail-emitted", audit.AuthLoginSuccess,
			audit.Event{ActorType: "user", ActorID: "u-3301"})
		seedAuditRows(t, pool, storedAuditEvent{
			ID: fixtureID(3302), CorrelationID: "fixture-corr-nodetail-stored",
			Action: "fixture.item.nodetail", ActorType: "system",
			OccurredAt: fixtureTime(t, "2026-05-05T00:00:00Z"),
		})
		for _, tc := range []struct{ name, corr, action, actorType string }{
			{"emitted_without_detail", "fixture-corr-nodetail-emitted", "auth.login.success", "user"},
			{"stored_null_detail", "fixture-corr-nodetail-stored", "fixture.item.nodetail", "system"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				items, _ := auditPage(t, url, auth.RoleAuditor, "correlation_id="+tc.corr)
				if len(items) != 1 {
					t.Fatalf("%d items, want 1", len(items))
				}
				it := items[0]
				if v, present := it["detail"]; present {
					t.Errorf("item.detail is present as %s; an event with no recorded detail omits the key", jsonKind(v))
				}
				for _, kv := range [][2]string{
					{"correlation_id", tc.corr}, {"action", tc.action}, {"actor_type", tc.actorType},
				} {
					if got, ok := it[kv[0]].(string); !ok || got != kv[1] {
						t.Errorf("item.%s is %s, want the string %s", kv[0], jsonKind(it[kv[0]]), kv[1])
					}
				}
				if _, ok := it["id"].(string); !ok {
					t.Errorf("item.id is %s, want a string", jsonKind(it["id"]))
				}
				for _, k := range []string{"occurred_at", "recorded_at"} {
					s, ok := it[k].(string)
					if !ok {
						t.Errorf("item.%s is %s, want a string", k, jsonKind(it[k]))
					} else if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
						t.Errorf("item.%s is not an RFC 3339 date-time", k)
					}
				}
				if _, present := it["redactions"]; !present {
					t.Errorf("item.redactions is absent; C-05 requires it on every item")
				}
			})
		}
	})
}

// wantEmptyRedactions checks one decoded item's redactions is a JSON array
// with no entries. It prints the JSON kind only, never a value.
func wantEmptyRedactions(t *testing.T, what string, it map[string]any) {
	t.Helper()
	r, present := it["redactions"]
	if !present {
		t.Errorf("%s: item.redactions is absent, want []", what)
		return
	}
	arr, ok := r.([]any)
	if !ok {
		t.Errorf("%s: item.redactions is %s, want []", what, jsonKind(r))
		return
	}
	if len(arr) != 0 {
		t.Errorf("%s: item.redactions has %d entries, want []", what, len(arr))
	}
}

// @ac AC-34
// api-audit-events-query/AC-34 (v1.6.0, CP bugs/OW-OW-181): an event the
// writer scrubbed nothing from carries redactions [], never null, in the
// list and in the JSON export.
func TestAPI_AuditEvents_UnscrubbedEventRedactionsEmptyArray(t *testing.T) {
	t.Run("api-audit-events-query/AC-34", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		clearAuditEvents(t, pool)
		plain, err := json.Marshal(map[string]any{"method": "password"})
		if err != nil {
			t.Fatal("marshal fixture detail")
		}
		emitAuditEventSync(t, "fixture-corr-unscrubbed-plain", audit.AuthLoginSuccess,
			audit.Event{ActorType: "user", ActorID: "u-3401", Detail: plain})
		emitAuditEventSync(t, "fixture-corr-unscrubbed-nodetail", audit.AuthLoginSuccess,
			audit.Event{ActorType: "user", ActorID: "u-3402"})
		for _, tc := range []struct{ name, corr string }{
			{"no_sensitive_key", "fixture-corr-unscrubbed-plain"},
			{"no_detail", "fixture-corr-unscrubbed-nodetail"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				items, _ := auditPage(t, url, auth.RoleAuditor, "correlation_id="+tc.corr)
				if len(items) != 1 {
					t.Fatalf("getAuditEvents: %d items, want 1", len(items))
				}
				if got, _ := items[0]["correlation_id"].(string); got != tc.corr {
					t.Errorf("getAuditEvents: item.correlation_id is not %s", tc.corr)
				}
				wantEmptyRedactions(t, "getAuditEvents", items[0])
				if tc.name == "no_sensitive_key" {
					if d, ok := items[0]["detail"].(map[string]any); !ok || len(d) != 1 || d["method"] != "password" {
						t.Errorf("getAuditEvents: item.detail is not exactly method: password")
					}
				}

				const what = "getAuditEventsExport format=json"
				resp, body := exportAs(t, url, auth.RoleAuditor, "format=json&correlation_id="+tc.corr)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("%s: status = %d, want 200", what, resp.StatusCode)
				}
				wantMediaType(t, what, resp, "application/json")
				var arr []map[string]any
				if err := json.Unmarshal(body, &arr); err != nil {
					t.Fatalf("%s: body is not a JSON array of objects", what)
				}
				if len(arr) != 1 {
					t.Fatalf("%s: %d elements, want 1", what, len(arr))
				}
				if got, _ := arr[0]["correlation_id"].(string); got != tc.corr {
					t.Errorf("%s: element.correlation_id is not %s", what, tc.corr)
				}
				wantEmptyRedactions(t, what, arr[0])
			})
		}
	})
}

// @ac AC-35
// api-audit-events-query/AC-35 (v1.6.0, CP bugs/OW-OW-182): one more
// matching event than the limit gives a full page with the compound cursor
// of its last item, and following that cursor returns exactly the one
// remaining event with next_cursor null.
func TestAPI_AuditEvents_OneMoreThanLimitCursor(t *testing.T) {
	t.Run("api-audit-events-query/AC-35", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		clearAuditEvents(t, pool)
		// Fixtures 3501..3504 at 2026-03-05T00:01 .. 00:04.
		seedAuditRows(t, pool, fixtureRange(3500, 4, fixtureTime(t, "2026-03-05T00:00:00Z"), time.Minute, "fixture.list.plusone")...)

		items, page := auditPage(t, url, auth.RoleAuditor, "limit=3")
		wantIDsInOrder(t, "first page", itemIDs(t, "first page", items), fixtureIDsDesc(3500, 4, 2))
		cursor, ok := page["next_cursor"].(string)
		if !ok {
			t.Fatalf("first page: next_cursor is %s, want a string; one more event matches", jsonKind(page["next_cursor"]))
		}
		// The time part names the boundary instant; its zone offset follows
		// the server's clock zone, so compare instants, as AC-15 does.
		tsPart, idPart, found := strings.Cut(cursor, "|")
		if !found {
			t.Errorf("first page: next_cursor has no | separator")
		} else {
			if ts, err := time.Parse(time.RFC3339Nano, tsPart); err != nil {
				t.Errorf("first page: next_cursor time part is not RFC 3339")
			} else if !ts.Equal(fixtureTime(t, "2026-03-05T00:02:00Z")) {
				t.Errorf("first page: next_cursor time part is not the last item's occurred_at (fixture 3502)")
			}
			if idPart != fixtureID(3502) {
				t.Errorf("first page: next_cursor id part is not the last item's id (fixture 3502)")
			}
		}

		items, page = auditPage(t, url, auth.RoleAuditor, "limit=3&cursor="+neturl.QueryEscape(cursor))
		wantIDsInOrder(t, "second page", itemIDs(t, "second page", items), []string{fixtureID(3501)})
		if page["next_cursor"] != nil {
			t.Errorf("second page: next_cursor is %s, want null", jsonKind(page["next_cursor"]))
		}
	})
}
