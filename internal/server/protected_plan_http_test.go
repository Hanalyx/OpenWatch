package server

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-19
func TestProtectedPreviewHTTPRefusesMissingAccount(t *testing.T) {
	t.Run("api-remediation/AC-19", func(t *testing.T) {
		url, pool, server := freshAPIServerWithHandles(t)
		host := seedHostForIntel(t, pool)
		id := seedPendingRemediation(t, pool, host, roleUserIDs[auth.RoleOpsLead], "sysctl-net-ipv4-ip-forward")
		process := server.handlers.protection
		reads, err := kensa.NewReadCoordinator(kensa.ReadDependencies{Process: process, Store: process.Observations(), KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: systemconfig.NewStore(pool, nil)})
		if err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int64
		server.WithProtectedRemediationPlan(reads, func(context.Context, *kensa.ReadOperation) (*kensa.RemediationPlan, kensa.FailureReason, error) {
			calls.Add(1)
			return &kensa.RemediationPlan{RuleID: "sysctl-net-ipv4-ip-forward"}, "", nil
		})
		response := doReq(t, asRole(t, "GET", url+"/api/v1/remediation/requests/"+id.String()+"/plan", auth.RoleOpsLead, nil))
		defer response.Body.Close()
		raw, err := io.ReadAll(response.Body)
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), "no_credential") || calls.Load() != 0 {
			t.Fatalf("status=%d body=%s calls=%d", response.StatusCode, raw, calls.Load())
		}
		absent := doReq(t, asRole(t, "GET", url+"/api/v1/remediation/requests/"+uuid.NewString()+"/plan", auth.RoleOpsLead, nil))
		defer absent.Body.Close()
		if absent.StatusCode != http.StatusNotFound {
			t.Fatalf("missing request status=%d", absent.StatusCode)
		}
	})
}
