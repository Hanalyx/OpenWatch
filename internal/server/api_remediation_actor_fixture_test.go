//go:build openwatch_adapter_fixture

package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-17
// The :execute and :rollback handlers place the calling user in the signed
// job they queue. On the protected path that job is the v2 mutationjob
// envelope, so the caller is read from the payload that verifies with the
// queue key, never from unsigned JSON. Replaces the untagged test of the same
// name, which read the legacy v1 body and needs a server with no protected
// store, where both handlers now answer 503. Each fixture is a fresh
// server, which seeds its own role users, so the caller is read after it.
func TestAPI_Remediation_ActHandlersSignTheCaller(t *testing.T) {
	t.Run("api-remediation/AC-17", func(t *testing.T) {
		signed := func(t *testing.T, srv *Server, job uuid.UUID, raw []byte) mutationjob.Payload {
			t.Helper()
			payload, e := mutationjob.Verify(srv.handlers.scanQueueKey, raw)
			if e != nil {
				t.Fatalf("job %s does not verify with the queue key: %v", job, e)
			}
			return payload
		}

		url, pool, srv := mutationAPIFixture(t)
		host := seedHostForIntel(t, pool)
		approved := seedRemediationInStatus(t, pool, host, roleUserIDs[auth.RoleOpsLead], "rule-exec-actor", "approved")
		ex := doReq(t, asRole(t, http.MethodPost, url+"/api/v1/remediation/requests/"+approved.String()+":execute", auth.RoleSecurityAdmin, map[string]any{}))
		_ = ex.Body.Close()
		if ex.StatusCode != http.StatusAccepted {
			t.Fatalf("execute = %d, want 202", ex.StatusCode)
		}
		var job uuid.UUID
		var raw []byte
		if e := pool.QueryRow(context.Background(), "SELECT a.job_id,q.payload FROM mutation_actions a JOIN job_queue q ON q.id=a.job_id WHERE a.request_id=$1 AND a.kind='apply'", approved).Scan(&job, &raw); e != nil {
			t.Fatal(e)
		}
		if p := signed(t, srv, job, raw); p.Kind != mutationjob.Apply || p.Actor.Type != "user" || p.Actor.ID != roleUserIDs[auth.RoleSecurityAdmin].String() {
			t.Errorf("the execute job does not carry the calling user: kind=%v actor=%+v", p.Kind, p.Actor)
		}

		url, pool, srv, executed, _ := rollbackRetryAPIFixture(t)
		rb := doReq(t, asRole(t, http.MethodPost, url+"/api/v1/remediation/requests/"+executed.String()+":rollback", auth.RoleSecurityAdmin, map[string]any{}))
		_ = rb.Body.Close()
		if rb.StatusCode != http.StatusAccepted {
			t.Fatalf("rollback = %d, want 202", rb.StatusCode)
		}
		if e := pool.QueryRow(context.Background(), "SELECT a.job_id,q.payload FROM mutation_actions a JOIN job_queue q ON q.id=a.job_id WHERE a.request_id=$1 AND a.kind='rollback'", executed).Scan(&job, &raw); e != nil {
			t.Fatal(e)
		}
		if p := signed(t, srv, job, raw); p.Kind != mutationjob.Rollback || p.Actor.Type != "user" || p.Actor.ID != roleUserIDs[auth.RoleSecurityAdmin].String() {
			t.Errorf("the rollback job does not carry the calling user: kind=%v actor=%+v", p.Kind, p.Actor)
		}
	})
}
