// @spec api-audit-events-query

package server

import (
	"net/http"
	neturl "net/url"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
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
