package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// seedPreProtectionRemediation inserts a request the earlier version applied:
// the given status and one committed journal step with a Kensa transaction ID
// and no mutation action.
func seedPreProtectionRemediation(t *testing.T, pool *pgxpool.Pool, host uuid.UUID, rule, status string) uuid.UUID {
	t.Helper()
	id := seedRemediationInStatus(t, pool, host, roleUserIDs[auth.RoleOpsLead], rule, status)
	if _, e := pool.Exec(context.Background(), "INSERT INTO remediation_transactions(id,request_id,ordinal,rule_id,kensa_txn_id,phase_result) VALUES($1,$2,0,$3,$4,'committed')", uuid.New(), id, rule, uuid.NewString()); e != nil {
		t.Fatal(e)
	}
	return id
}

// rollbackAvailableOf reads one request as a viewer and returns its
// rollback_available, failing when the field is absent or not a boolean.
func rollbackAvailableOf(t *testing.T, url string, id uuid.UUID) bool {
	t.Helper()
	response := doReq(t, asRole(t, http.MethodGet, url+"/api/v1/remediation/requests/"+id.String(), auth.RoleViewer, nil))
	defer response.Body.Close()
	var body map[string]any
	if e := json.NewDecoder(response.Body).Decode(&body); e != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %d %v", id, response.StatusCode, e)
	}
	v, ok := body["rollback_available"].(bool)
	if !ok {
		t.Fatalf("GET %s: rollback_available absent or not a boolean: %v", id, body["rollback_available"])
	}
	return v
}

// listedRollbackAvailable lists a host's requests as a viewer and returns each
// one's rollback_available.
func listedRollbackAvailable(t *testing.T, url string, host uuid.UUID) map[string]any {
	t.Helper()
	response := doReq(t, asRole(t, http.MethodGet, url+"/api/v1/remediation/requests?host_id="+host.String(), auth.RoleViewer, nil))
	defer response.Body.Close()
	var body struct {
		Requests []map[string]any `json:"requests"`
	}
	if e := json.NewDecoder(response.Body).Decode(&body); e != nil || response.StatusCode != http.StatusOK {
		t.Fatalf("list: %d %v", response.StatusCode, e)
	}
	out := map[string]any{}
	for _, r := range body.Requests {
		out[r["id"].(string)] = r["rollback_available"]
	}
	return out
}

// postRollbackError posts :rollback as security_admin and returns the status
// and the error envelope.
func postRollbackError(t *testing.T, url string, id uuid.UUID) (int, map[string]any) {
	t.Helper()
	response := doReq(t, asRole(t, http.MethodPost, url+"/api/v1/remediation/requests/"+id.String()+":rollback", auth.RoleSecurityAdmin, map[string]any{}))
	defer response.Body.Close()
	raw, _ := io.ReadAll(response.Body)
	var env struct {
		Error map[string]any `json:"error"`
	}
	_ = json.Unmarshal(raw, &env)
	return response.StatusCode, env.Error
}

// wantRollbackUnavailable checks the fixed 409 refusal.
func wantRollbackUnavailable(t *testing.T, what string, status int, env map[string]any) {
	t.Helper()
	if status != http.StatusConflict || env["code"] != "remediation.rollback_unavailable" || env["fault"] != "client" || env["retryable"] != false || env["human_message"] != rollbackUnavailableMessage {
		t.Fatalf("%s: %d %v, want 409 remediation.rollback_unavailable, client, not retryable, with the fixed message", what, status, env)
	}
}

// @spec api-remediation
// @ac AC-38
// With no protected mutation store bound, a rollback of a change applied
// before protected remediation still answers the permanent 409, not the
// retryable 503, and the read and list report rollback_available false for it
// and for a request that is not executed.
func TestAPIRollbackUnavailableBeforeProtection(t *testing.T) {
	t.Run("api-remediation/AC-38", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		host := seedHostForIntel(t, pool)
		executed := seedPreProtectionRemediation(t, pool, host, "pre-protection-executed", "executed")
		staged := seedPreProtectionRemediation(t, pool, host, "pre-protection-staged", "staged")
		approved := seedRemediationInStatus(t, pool, host, roleUserIDs[auth.RoleOpsLead], "not-executed", "approved")
		listed := listedRollbackAvailable(t, url, host)
		for _, id := range []uuid.UUID{executed, staged, approved} {
			if rollbackAvailableOf(t, url, id) {
				t.Fatalf("GET %s: rollback_available true, want false", id)
			}
			if listed[id.String()] != false {
				t.Fatalf("list %s: rollback_available %v, want false", id, listed[id.String()])
			}
		}
		for _, id := range []uuid.UUID{executed, staged} {
			status, env := postRollbackError(t, url, id)
			wantRollbackUnavailable(t, id.String(), status, env)
		}
		var jobs, actions int
		if e := pool.QueryRow(context.Background(), "SELECT (SELECT count(*) FROM job_queue WHERE job_type='remediation'),(SELECT count(*) FROM mutation_actions)").Scan(&jobs, &actions); e != nil || jobs != 0 || actions != 0 {
			t.Fatalf("refused rollbacks recorded jobs=%d actions=%d (%v)", jobs, actions, e)
		}
	})
}

// @spec api-remediation
// @ac AC-38
// The store's own refusal maps to the same 409, for a request whose record
// changed between the handler's read and the store's transaction.
func TestRollbackUnavailableEnqueueOutcome(t *testing.T) {
	t.Run("api-remediation/AC-38", func(t *testing.T) {
		w := httptest.NewRecorder()
		(&handlers{}).writeEnqueueOutcome(w, remediation.Request{}, mutationjob.Rollback, protectedmutation.EnqueueResult{}, fmt.Errorf("enqueue: %w", protectedmutation.ErrRollbackUnavailable))
		var env struct {
			Error map[string]any `json:"error"`
		}
		if e := json.Unmarshal(w.Body.Bytes(), &env); e != nil {
			t.Fatal(e)
		}
		wantRollbackUnavailable(t, "store refusal", w.Code, env.Error)
	})
}
