//go:build openwatch_adapter_fixture

package server

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func mutationAPIFixture(t *testing.T) (string, *pgxpool.Pool, *Server) {
	t.Helper()
	url, pool, srv := freshAPIServerWithHandles(t)
	store, e := protectedmutation.NewAdapterFixtureMutationStore(t, protectedmutation.Dependencies{Pool: pool, QueueKey: srv.handlers.scanQueueKey, Observations: credprotect.New(pool), Journal: srv.handlers.remediationSvc, Current: transactionlog.NewWriter(pool, nil), Feed: notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(pool))})
	if e != nil {
		t.Fatal(e)
	}
	srv.WithProtectedMutations(store)
	return url, pool, srv
}

// @spec api-remediation
// @ac AC-26
func TestAPIMutationV2EnqueueAndDuplicate(t *testing.T) {
	t.Run("api-remediation/AC-26", func(t *testing.T) {
		url, pool, srv := mutationAPIFixture(t)
		host := seedHostForIntel(t, pool)
		id := seedRemediationInStatus(t, pool, host, roleUserIDs[auth.RoleOpsLead], "mutation-fixture", "approved")
		target := url + "/api/v1/remediation/requests/" + id.String() + ":execute"
		denied := doReq(t, asRole(t, "POST", target, auth.RoleViewer, map[string]any{}))
		denied.Body.Close()
		if denied.StatusCode != 403 {
			t.Fatal(denied.StatusCode)
		}
		var first map[string]any
		for range 2 {
			response := doReq(t, asRole(t, "POST", target, auth.RoleSecurityAdmin, map[string]any{}))
			var body map[string]any
			_ = json.NewDecoder(response.Body).Decode(&body)
			response.Body.Close()
			if response.StatusCode != http.StatusAccepted || body["status"] != "queued" || body["job_id"] == "" {
				t.Fatal(response.StatusCode, body)
			}
			if first != nil && body["job_id"] != first["job_id"] {
				t.Fatal("duplicate job identity", first, body)
			}
			first = body
		}
		var raw []byte
		var actions, jobs, intents int
		if e := pool.QueryRow(context.Background(), `SELECT payload,(SELECT count(*) FROM mutation_actions),(SELECT count(*) FROM job_queue WHERE job_type='remediation'),(SELECT count(*) FROM audit_events WHERE action='remediation.executed' AND detail->>'outcome'='queued') FROM job_queue WHERE id=$1`, first["job_id"]).Scan(&raw, &actions, &jobs, &intents); e != nil {
			t.Fatal(e)
		}
		payload, e := mutationjob.Verify(srv.handlers.scanQueueKey, raw)
		if e != nil || payload.RequestID != id || payload.Actor.Type != "user" || payload.Actor.ID != roleUserIDs[auth.RoleSecurityAdmin].String() || payload.ActionID == uuid.Nil || payload.TargetTxnID != uuid.Nil {
			t.Fatal(payload, e)
		}
		if actions != 1 || jobs != 1 || intents != 1 {
			t.Fatal(actions, jobs, intents)
		}
		response := doReq(t, asRole(t, "GET", url+"/api/v1/remediation/requests/"+id.String(), auth.RoleViewer, nil))
		data, _ := io.ReadAll(response.Body)
		response.Body.Close()
		var view struct {
			Summary map[string]any `json:"protected_mutation"`
		}
		if json.Unmarshal(data, &view) != nil || view.Summary["disposition"] != "queued" || len(view.Summary) != 7 {
			t.Fatal(string(data))
		}
		for _, secret := range []string{"source_pin", "submission_id", "fingerprint", "native_bytes", "owner_pid"} {
			if strings.Contains(string(data), secret) {
				t.Fatal("diagnostic leaks authority", secret)
			}
		}
	})
}

// @spec system-audit-emission
// @ac AC-27
func TestAPIMutationIntentUsesCallingPrincipal(t *testing.T) {
	t.Run("system-audit-emission/AC-27", func(t *testing.T) {
		url, pool, _ := mutationAPIFixture(t)
		host := seedHostForIntel(t, pool)
		owner := roleUserIDs[auth.RoleAdmin].String()
		raw, token := mintTokenAs(t, url, auth.RoleAdmin, auth.RoleAdmin)
		for _, caller := range []auditCaller{{mode: "session", actorTyp: "user", actorID: owner}, {mode: "token", bearer: raw, actorTyp: "api_key", actorID: token.String()}} {
			id := seedRemediationInStatus(t, pool, host, roleUserIDs[auth.RoleOpsLead], "mutation-fixture-"+caller.mode, "approved")
			status, _, corr := caller.call(t, url, "POST", "/api/v1/remediation/requests/"+id.String()+":execute", map[string]any{})
			if status != 202 {
				t.Fatal(status)
			}
			rows := auditRowsFor(t, pool, corr, "remediation.executed")
			if len(rows) != 1 || rows[0].ActorType != caller.actorTyp || rows[0].ActorID != caller.actorID {
				t.Fatal("intent actor changed", rows)
			}
			if caller.mode == "token" && rows[0].ActorID == owner {
				t.Fatal("token substituted owner")
			}
		}
	})
}
