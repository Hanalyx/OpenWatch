// @spec api-remediation
//
// AC traceability (this file):
//
//	AC-28  TestRemediationWorker_StoreUnavailableNamesRunbook

package worker

import (
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
)

// @ac AC-28
// AC-28, through the worker: when boot recorded kensa_store_unavailable, an
// execute fails before any host contact. The review note and the failure
// notification carry the store's fixed message, which names the runbook,
// and no Kensa text; the audit event carries the code.
func TestRemediationWorker_StoreUnavailableNamesRunbook(t *testing.T) {
	t.Run("api-remediation/AC-28", func(t *testing.T) {
		pool := freshPool(t)
		hostID := seedHost(t, pool, seedUser(t, pool))
		const ruleID = "audit-sudo-log"

		rec := &emitRecorder{}
		svc := recordingSvc(pool, rec)
		reqID := seedApprovedRequest(t, pool, svc, hostID, ruleID)
		qkey := remediationKey(t)
		gov := &govRecorder{}
		var calls atomic.Int64
		rw := NewRemediationWorker(RemediationConfig{
			Pool: pool, Service: svc, QueueKey: qkey, Emit: rec.Emit(), Governance: gov,
			Executor: kensa.NewExecutor(stubBridge{plain: []byte("x")}, rec.executorEmit()).
				WithRemediateFunc(fakeRemediate("committed", &calls), noopRollback()).
				WithRemediationUnavailable(kensa.KensaStoreUnavailable, kensa.KensaStoreUnavailableMessage),
			Writer: transactionlog.NewWriter(pool, rec.writerEmit()),
		})
		jobID := enqueueRemediationJob(t, pool, qkey, reqID, hostID, ruleID)
		processOne(t, pool, rw)

		if calls.Load() != 0 {
			t.Errorf("remediate calls = %d, want 0 (no host contact)", calls.Load())
		}
		if st := requestStatus(t, pool, reqID); st != string(remediation.StatusFailed) {
			t.Errorf("request status = %q, want failed", st)
		}
		const wantNote = "Remediation did not start: the Kensa remediation store could not be opened on this server; " +
			"see docs/runbooks/KENSA_REMEDIATION_STORE.md. No host change was made."
		if note := requestNote(t, pool, reqID); note != wantNote {
			t.Errorf("review_note = %q, want %q", note, wantNote)
		}
		if len(gov.reasons) != 1 || gov.reasons[0] != wantNote {
			t.Errorf("notification reasons = %q, want [%q]", gov.reasons, wantNote)
		}
		for _, r := range gov.reasons {
			if strings.Contains(r, "kensa:") || strings.Contains(r, "open store") {
				t.Errorf("notification reason %q carries Kensa's text", r)
			}
		}
		if n := journalCount(t, pool, reqID); n != 0 {
			t.Errorf("journal rows = %d, want 0", n)
		}
		if js := jobStatus(t, pool, jobID); js != queue.StatusCompleted {
			t.Errorf("job status = %q, want completed", js)
		}
		_, detail := terminalDetail(t, rec, audit.RemediationExecuted)
		if detail["outcome"] != "failed" || detail["reason_code"] != kensa.KensaStoreUnavailable {
			t.Errorf("audit detail = %v, want outcome failed and reason_code %s", detail, kensa.KensaStoreUnavailable)
		}
	})
}
