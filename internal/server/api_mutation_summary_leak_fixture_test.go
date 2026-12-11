//go:build openwatch_adapter_fixture

package server

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// protectedInternals returns every stored value of one protected mutation that
// an API response must never carry: submission, claim, lease and entry
// identities, the native owner, the source and engine pins, and the journal's
// raw evidence. Values shorter than eight characters are dropped, so a short
// number cannot match by accident.
func protectedInternals(t *testing.T, pool *pgxpool.Pool, request uuid.UUID) []string {
	t.Helper()
	rows, e := pool.Query(context.Background(), `
		SELECT v FROM (
			SELECT s.id::text AS v FROM credprotect_submissions s
			UNION ALL SELECT s.owner_machine FROM credprotect_submissions s
			UNION ALL SELECT s.owner_start FROM credprotect_submissions s
			UNION ALL SELECT l.submission_id::text FROM mutation_submission_links l JOIN mutation_actions a ON a.id=l.action_id WHERE a.request_id=$1
			UNION ALL SELECT l.profile_id::text FROM mutation_submission_links l JOIN mutation_actions a ON a.id=l.action_id WHERE a.request_id=$1
			UNION ALL SELECT l.evidence_id::text FROM mutation_submission_links l JOIN mutation_actions a ON a.id=l.action_id WHERE a.request_id=$1
			UNION ALL SELECT a.source_pin FROM mutation_actions a WHERE a.request_id=$1
			UNION ALL SELECT a.engine_pin FROM mutation_actions a WHERE a.request_id=$1
			UNION ALL SELECT a.engine_module_sum FROM mutation_actions a WHERE a.request_id=$1
			UNION ALL SELECT e.id::text FROM mutation_entries e JOIN mutation_actions a ON a.id=e.action_id WHERE a.request_id=$1
			UNION ALL SELECT e.claim_id::text FROM mutation_entries e JOIN mutation_actions a ON a.id=e.action_id WHERE a.request_id=$1
			UNION ALL SELECT e.lease_token::text FROM mutation_entries e JOIN mutation_actions a ON a.id=e.action_id WHERE a.request_id=$1
			UNION ALL SELECT r.lease_token::text FROM mutation_receipts r JOIN mutation_actions a ON a.id=r.action_id WHERE a.request_id=$1
			UNION ALL SELECT j.evidence::text FROM remediation_transactions j WHERE j.request_id=$1
			UNION ALL SELECT key FROM remediation_transactions j, jsonb_object_keys(j.evidence) AS key WHERE j.request_id=$1
		) x WHERE v IS NOT NULL AND length(v) >= 8`, request)
	if e != nil {
		t.Fatal(e)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var v string
		if e = rows.Scan(&v); e != nil {
			t.Fatal(e)
		}
		out = append(out, v)
	}
	if e = rows.Err(); e != nil {
		t.Fatal(e)
	}
	return out
}

// @spec api-remediation
// @ac AC-37
// A recorded protected mutation reaches the API only as its closed summary.
// The request read, the list, and the 409 and 503 refusals carry none of the
// mutation's stored internals, and completed and failed outcomes stay
// distinct from each other and from not_recorded.
func TestAPIMutationSummaryLeaksNoInternals(t *testing.T) {
	t.Run("api-remediation/AC-37", func(t *testing.T) {
		keys := []string{"disposition", "kind", "origin_disposition", "progress", "reason", "unresolved", "version"}
		for _, tc := range []struct {
			name        string
			mode        protectedmutation.AdapterFixtureMutationMode
			status      string
			disposition string
		}{
			{"completed", protectedmutation.AdapterFixtureMutationComplete, "executed", "completed"},
			{"failed", protectedmutation.AdapterFixtureMutationPartialError, "failed", "failed"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				url, pool, srv, request, _ := protectedApplyAPIFixture(t, tc.mode)
				internals := protectedInternals(t, pool, request)
				if len(internals) < 5 {
					t.Fatalf("fixture stored only %d internal values; the leak check would be empty", len(internals))
				}
				leaks := func(what, body string) {
					t.Helper()
					for _, v := range internals {
						if strings.Contains(body, v) {
							t.Errorf("%s carries a stored internal value %q", what, v)
						}
					}
				}
				base := url + "/api/v1/remediation/requests"
				got := doReq(t, asRole(t, http.MethodGet, base+"/"+request.String(), auth.RoleViewer, nil))
				if got.StatusCode != http.StatusOK {
					t.Fatalf("viewer read status %d", got.StatusCode)
				}
				body := readBody(t, got)
				var view struct {
					Status  string         `json:"status"`
					Summary map[string]any `json:"protected_mutation"`
				}
				if e := json.Unmarshal([]byte(body), &view); e != nil {
					t.Fatal(e)
				}
				var have []string
				for k := range view.Summary {
					have = append(have, k)
				}
				sort.Strings(have)
				if strings.Join(have, ",") != strings.Join(keys, ",") {
					t.Fatalf("summary keys %v, want exactly %v", have, keys)
				}
				if view.Status != tc.status || view.Summary["disposition"] != tc.disposition || view.Summary["disposition"] == "not_recorded" {
					t.Fatalf("request %q with disposition %v, want %q and %q", view.Status, view.Summary["disposition"], tc.status, tc.disposition)
				}
				leaks("request read", body)
				list := doReq(t, asRole(t, http.MethodGet, base, auth.RoleViewer, nil))
				if list.StatusCode != http.StatusOK {
					t.Fatalf("viewer list status %d", list.StatusCode)
				}
				listed := readBody(t, list)
				if !strings.Contains(listed, request.String()) {
					t.Fatal("list omits the request")
				}
				leaks("request list", listed)
				conflict := doReq(t, asRole(t, http.MethodPost, base+"/"+request.String()+":execute", auth.RoleSecurityAdmin, map[string]any{}))
				if conflict.StatusCode != http.StatusConflict {
					t.Fatalf("execute on a terminal request status %d, want 409", conflict.StatusCode)
				}
				leaks("409 refusal", readBody(t, conflict))
				srv.WithProtectedMutations(nil)
				unavailable := doReq(t, asRole(t, http.MethodPost, base+"/"+request.String()+":rollback", auth.RoleSecurityAdmin, map[string]any{}))
				if tc.disposition == "completed" && unavailable.StatusCode != http.StatusServiceUnavailable {
					t.Fatalf("rollback without a mutation store status %d, want 503", unavailable.StatusCode)
				}
				leaks("refusal without a mutation store", readBody(t, unavailable))
			})
		}
	})
}
