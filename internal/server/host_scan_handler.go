// On-demand compliance scan — POST /hosts/{id}/scans.
//
// Creates the scan_runs logbook row and enqueues the HMAC-signed scan
// job the worker executes via Kensa. The response is 202 + scan_id;
// the scan is asynchronous (completion lands in
// host_rule_state/transactions and on the event bus).
//
// Spec: specs/api/host-scan.spec.yaml.
package server

import (
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/google/uuid"
	openapitypes "github.com/oapi-codegen/runtime/types"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/server/api"
)

// PostHostScan implements api.ServerInterface. Spec api-host-scan
// AC-01..AC-07.
func (h *handlers) PostHostScan(
	w http.ResponseWriter,
	r *http.Request,
	id openapitypes.UUID,
	_ api.PostHostScanParams,
) {
	if denied := auth.EnforcePermission(w, r, auth.HostWrite); denied {
		return
	}
	if h.scanQueueKey == nil {
		writeError(w, http.StatusServiceUnavailable, "server.unavailable", "server",
			"scan queue not wired", true)
		return
	}

	ctx := r.Context()
	hostID := uuid.UUID(id)

	// The requester is the accountable user, never ident.ID: on an API
	// token ID is the token's own id, which scan_runs.requested_by (a
	// users FK) cannot hold. An authenticated identity with no accountable
	// user is a binder defect, refused before any side effect.
	// Spec api-host-scan C-05; bugs/OW-097.
	ident := auth.FromContext(ctx)
	requester, ok := ident.AccountableUser()
	if !ok {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"caller has no accountable user", false)
		return
	}

	// Existence, single-flight and the insert run in the shared enqueue
	// path, in one transaction under the per-host enqueue lock that
	// postHostsScan also takes. Before, the active-run check read outside
	// any lock, so two concurrent requests could both enqueue.
	// Spec api-host-scan C-06, C-07; bugs/OW-097, bugs/OW-OW-176.
	results, err := h.enqueueOnDemandScans(ctx, []uuid.UUID{hostID}, requester)
	if err != nil {
		var ee *enqueueError
		msg := "enqueue failed"
		if errors.As(err, &ee) {
			switch ee.stage {
			case stageLookup:
				msg = "lookup failed"
			case stageRecord:
				msg = "scan run record failed"
			}
		}
		writeError(w, http.StatusInternalServerError, "server.error", "server", msg, true)
		return
	}
	res := results[0]
	switch res.Outcome {
	case enqueueNotFound:
		writeError(w, http.StatusNotFound, "hosts.not_found", "client",
			"host not found", false)
		return
	case enqueueAlreadyActive:
		// One active run per host: 409 naming the run that makes the host
		// busy, the run postHostsScan reports as already_active. detail
		// is additive; code and message are unchanged. Spec api-host-scan
		// C-02, AC-06.
		writeErrorWithDetail(w, http.StatusConflict, "conflict.scan_active", "client",
			fmt.Sprintf("a scan for this host is already %s (scan_id %s)", res.Status, res.ScanID), true,
			map[string]any{
				"scan_id":   res.ScanID.String(),
				"status":    string(res.Status),
				"queued_at": res.QueuedAt.UTC().Format(time.RFC3339Nano),
			})
		return
	}

	writeJSON(w, http.StatusAccepted, api.ScanRunQueued{
		ScanId:   res.ScanID,
		Status:   api.ScanRunQueuedStatusQueued,
		QueuedAt: res.QueuedAt,
	})
}
