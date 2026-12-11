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
// @ac AC-09
// A staged change that a protected apply recorded is reversible, so its
// rollback passes the precondition and the floor and reaches the support
// gate: the retryable 503 with no mutation support bound, and 202 with it.
// A staged request on the same host with only a pre-protection journal row
// is refused with the permanent 409 either way (AC-38).
func TestAPIRollbackStagedReachesGate(t *testing.T) {
	t.Run("api-remediation/AC-09", func(t *testing.T) {
		url, pool, srv, staged, _ := protectedApplyAPIFixture(t, protectedmutation.AdapterFixtureMutationStaged)
		ctx := context.Background()
		var status, phase string
		var protected bool
		if e := pool.QueryRow(ctx, `SELECT r.status,j.phase_result,j.mutation_action_id IS NOT NULL FROM remediation_requests r JOIN remediation_transactions j ON j.request_id=r.id WHERE r.id=$1`, staged).Scan(&status, &phase, &protected); e != nil || status != "staged" || phase != "staged" || !protected {
			t.Fatalf("protected staged apply left request %q, journal %q, protected %v (%v); want staged, staged, true", status, phase, protected, e)
		}
		if !rollbackAvailableOf(t, url, staged) {
			t.Fatal("a protected staged request reports rollback_available false")
		}
		var host uuid.UUID
		if e := pool.QueryRow(ctx, "SELECT host_id FROM remediation_requests WHERE id=$1", staged).Scan(&host); e != nil {
			t.Fatal(e)
		}
		pre := seedPreProtectionRemediation(t, pool, host, "pre-protection-staged", "staged")

		store := srv.handlers.mutationStore
		srv.WithProtectedMutations(nil)
		code, env := postRollbackError(t, url, staged)
		if code != http.StatusServiceUnavailable || env["code"] != "remediation.unavailable" || env["retryable"] != true {
			t.Fatalf("protected staged rollback with no store: %d %v, want the retryable 503", code, env)
		}
		code, env = postRollbackError(t, url, pre)
		wantRollbackUnavailable(t, "pre-protection staged, no store", code, env)

		srv.WithProtectedMutations(store)
		code, env = postRollbackError(t, url, pre)
		wantRollbackUnavailable(t, "pre-protection staged, bound store", code, env)
		r := doReq(t, asRole(t, http.MethodPost, url+"/api/v1/remediation/requests/"+staged.String()+":rollback", auth.RoleSecurityAdmin, map[string]any{}))
		r.Body.Close()
		if r.StatusCode != http.StatusAccepted {
			t.Fatalf("protected staged rollback with the store bound: %d, want 202", r.StatusCode)
		}
	})
}
