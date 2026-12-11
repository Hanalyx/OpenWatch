package server

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
)

// @spec api-remediation
// @ac AC-13
func TestRemediationPlan_FailsHonestly(t *testing.T) {
	t.Run("api-remediation/AC-13", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		host := seedHostForIntel(t, pool)
		id := seedPendingRemediation(t, pool, host, roleUserIDs[auth.RoleOpsLead], "sysctl-net-ipv4-ip-forward")
		target := url + "/api/v1/remediation/requests/" + id.String() + "/plan"
		response := doReq(t, asRole(t, "GET", target, auth.RoleOpsLead, nil))
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "remediation.plan_unavailable") {
			t.Fatalf("unbound preview status=%d body=%s", response.StatusCode, body)
		}
		request, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		anonymous := doReq(t, request)
		defer anonymous.Body.Close()
		if anonymous.StatusCode != http.StatusUnauthorized && anonymous.StatusCode != http.StatusForbidden {
			t.Fatalf("anonymous preview status=%d", anonymous.StatusCode)
		}
	})
}
