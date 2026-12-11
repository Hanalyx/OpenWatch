//go:build openwatch_adapter_fixture

package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-38
// rollback_available is true for a change a protected apply recorded and
// false for one applied before protected remediation and for a request that
// is not executed, on the read and the list. The pre-protection rollback is
// refused with the permanent 409 whether or not mutation support is bound;
// the protected one answers the retryable 503 when it is not.
func TestAPIRollbackAvailable(t *testing.T) {
	t.Run("api-remediation/AC-38", func(t *testing.T) {
		url, pool, srv, protected, _ := protectedApplyAPIFixture(t, protectedmutation.AdapterFixtureMutationComplete)
		var host uuid.UUID
		var status string
		if e := pool.QueryRow(context.Background(), "SELECT host_id,status FROM remediation_requests WHERE id=$1", protected).Scan(&host, &status); e != nil || status != "executed" {
			t.Fatalf("protected apply left status %q (%v)", status, e)
		}
		pre := seedPreProtectionRemediation(t, pool, host, "pre-protection", "executed")
		approved := seedRemediationInStatus(t, pool, host, roleUserIDs[auth.RoleOpsLead], "not-executed", "approved")
		want := map[uuid.UUID]bool{protected: true, pre: false, approved: false}
		listed := listedRollbackAvailable(t, url, host)
		for id, v := range want {
			if got := rollbackAvailableOf(t, url, id); got != v {
				t.Fatalf("GET %s: rollback_available %v, want %v", id, got, v)
			}
			if listed[id.String()] != v {
				t.Fatalf("list %s: rollback_available %v, want %v", id, listed[id.String()], v)
			}
		}

		code, env := postRollbackError(t, url, pre)
		wantRollbackUnavailable(t, "bound store", code, env)
		var actions int
		if e := pool.QueryRow(context.Background(), "SELECT count(*) FROM mutation_actions WHERE request_id=$1", pre).Scan(&actions); e != nil || actions != 0 {
			t.Fatalf("refused rollback recorded %d actions (%v)", actions, e)
		}

		srv.WithProtectedMutations(nil)
		code, env = postRollbackError(t, url, pre)
		wantRollbackUnavailable(t, "no store", code, env)
		code, env = postRollbackError(t, url, protected)
		if code != http.StatusServiceUnavailable || env["code"] != "remediation.unavailable" || env["retryable"] != true {
			t.Fatalf("protected rollback with no store: %d %v, want the retryable 503", code, env)
		}
	})
}
