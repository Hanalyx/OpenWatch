package server

import (
	"context"
	"net/http"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
)

// @spec api-remediation
// @ac AC-36
func TestAPIMutationRefusesUnavailableProductionCatalog(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		host := seedHostForIntel(t, pool)
		for _, target := range []struct{ status, verb string }{{"approved", "execute"}, {"staged", "rollback"}} {
			id := seedRemediationInStatus(t, pool, host, roleUserIDs[auth.RoleOpsLead], "unavailable-"+target.verb, target.status)
			response := doReq(t, asRole(t, "POST", url+"/api/v1/remediation/requests/"+id.String()+":"+target.verb, auth.RoleSecurityAdmin, map[string]any{}))
			response.Body.Close()
			if response.StatusCode != http.StatusServiceUnavailable {
				t.Errorf("%s %d want safe 503 with no production variants", target.verb, response.StatusCode)
			}
		}
		var jobs, actions int
		if e := pool.QueryRow(context.Background(), "SELECT (SELECT count(*) FROM job_queue WHERE job_type='remediation'),(SELECT count(*) FROM mutation_actions)").Scan(&jobs, &actions); e != nil {
			t.Fatal(e)
		}
		if jobs != 0 || actions != 0 {
			t.Fatal("unsupported mutation enqueued", jobs, actions)
		}
	})
}
