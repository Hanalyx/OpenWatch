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
	"github.com/Hanalyx/openwatch/internal/license"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-22
func TestProtectedPreviewHTTPRefusesMissingAccount(t *testing.T) {
	t.Run("api-remediation/AC-22", func(t *testing.T) {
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

// @spec api-remediation
// @ac AC-23
// Protected preview keeps the plan endpoint's existing gates. An anonymous
// caller is refused before any protected work, an absent request is a 404,
// and with no license loaded an authorized caller still reaches the
// protected read: the endpoint is free core and is never license-gated.
func TestProtectedPreviewKeepsAuthAndLicenseBehavior(t *testing.T) {
	t.Run("api-remediation/AC-23", func(t *testing.T) {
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
		target := url + "/api/v1/remediation/requests/" + id.String() + "/plan"
		request, err := http.NewRequest(http.MethodGet, target, nil)
		if err != nil {
			t.Fatal(err)
		}
		anonymous := doReq(t, request)
		_ = anonymous.Body.Close()
		if anonymous.StatusCode != http.StatusUnauthorized && anonymous.StatusCode != http.StatusForbidden {
			t.Fatalf("anonymous preview status %d, want 401 or 403", anonymous.StatusCode)
		}
		absent := doReq(t, asRole(t, http.MethodGet, url+"/api/v1/remediation/requests/"+uuid.NewString()+"/plan", auth.RoleViewer, nil))
		_ = absent.Body.Close()
		if absent.StatusCode != http.StatusNotFound {
			t.Fatalf("absent request status %d, want 404", absent.StatusCode)
		}
		for _, f := range license.AllFeatures() {
			if license.IsEnabled(f) && license.FeatureRegistry[f].Tier != license.TierFree {
				t.Fatalf("fixture has licensed feature %s; the free-core check needs no license", f)
			}
		}
		response := doReq(t, asRole(t, http.MethodGet, target, auth.RoleViewer, nil))
		raw, err := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode == http.StatusPaymentRequired || strings.Contains(string(raw), "license.") {
			t.Fatalf("free-core preview was license-gated: status %d body %s", response.StatusCode, raw)
		}
		if response.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(raw), "no_credential") {
			t.Fatalf("unlicensed viewer did not reach the protected read: status %d body %s", response.StatusCode, raw)
		}
		if calls.Load() != 0 {
			t.Fatalf("plan ran %d times without an account", calls.Load())
		}
	})
}
