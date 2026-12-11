package protectedmutation

import (
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/remediation"
)

// @spec api-remediation
// @ac AC-27
// AC-27, the protected reason lines: each failed outcome gets one fixed line.
// A refused rollback gets "rollback did not start: " and the code's notice; a
// rollback that restored only part of the host, or none of it, sends the
// operator to the request, since the protected path writes no job error. Every
// refusal code's notice is fixed text that names no path.
func TestProtectedFailureNoticeLines(t *testing.T) {
	t.Run("api-remediation/AC-27", func(t *testing.T) {
		refused := func(code string) remediation.MutationDecision {
			return remediation.MutationDecision{Code: code, RequestAfter: remediation.StatusFailed}
		}
		cases := []struct {
			name     string
			rollback bool
			d        remediation.MutationDecision
			result   *mutationresult.RollbackResult
			want     string
		}{
			{"apply_refused", false, refused(mutationresult.RefusalKensaStoreUnavailable), nil,
				"Remediation did not start: the Kensa remediation store could not be opened on this server; see docs/runbooks/KENSA_REMEDIATION_STORE.md. No host change was made."},
			{"apply_partially_applied", false, remediation.MutationDecision{RequestAfter: remediation.StatusPartiallyApplied}, nil,
				"Remediation did not complete, and the host may have been changed. Inspect this host and open the request for the reason."},
			{"apply_failed", false, remediation.MutationDecision{RequestAfter: remediation.StatusFailed}, nil,
				"Remediation did not complete. Open the request for the reason."},
			{"rollback_refused", true, refused(mutationresult.RefusalEvidenceKeyMissing), nil,
				"rollback did not start: the Kensa evidence signing key does not exist"},
			{"rollback_partially_restored", true, remediation.MutationDecision{RequestAfter: remediation.StatusExecuted}, &mutationresult.RollbackResult{Status: "partially_restored", Err: "SENTINEL"},
				"rollback restored the host only in part. Inspect this host. The request stays executed; open the request for the reason."},
			{"rollback_failed", true, remediation.MutationDecision{RequestAfter: remediation.StatusExecuted}, &mutationresult.RollbackResult{Status: "failed", Err: "SENTINEL"},
				"rollback did not restore the host. The request stays executed; open the request for the reason."},
			{"rollback_no_result", true, remediation.MutationDecision{RequestAfter: remediation.StatusExecuted}, nil,
				"rollback did not restore the host. The request stays executed; open the request for the reason."},
		}
		for _, c := range cases {
			if got := failureNotice(c.rollback, c.d, c.result); got != c.want {
				t.Errorf("%s: notice %q, want %q", c.name, got, c.want)
			}
		}

		seen := map[string]string{}
		for _, code := range mutationresult.RefusalCodes {
			notice := mutationresult.RefusalNotice(code)
			if notice == mutationresult.RefusalNoticeFallback || strings.Contains(notice, "/etc/") || strings.Contains(notice, "/var/") {
				t.Errorf("%s: notice %q, want its own fixed text naming no path", code, notice)
			}
			if other, dup := seen[notice]; dup {
				t.Errorf("%s and %s share the notice %q", code, other, notice)
			}
			seen[notice] = code
		}
		if got := mutationresult.RefusalNotice("some_future_code"); got != mutationresult.RefusalNoticeFallback {
			t.Errorf("unknown code: notice %q, want the fallback", got)
		}
	})
}
