// Selected-host scan: POST /api/v1/hosts:scan.
//
// Queues one on-demand scan per selected host through the enqueue path
// postHostScan uses, and answers 207 with one entry per requested id.
// Execution is bounded by the worker's scan concurrency, not by this
// request: on-demand jobs do not join the scheduler's per-tick limit
// (owner decision O-2).
//
// Spec: specs/api/host-selection-scan.spec.yaml.
package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/server/api"
)

// maxHostSelection is the most host ids one postHostsScan may name. The
// OpenAPI maxItems on HostSelectionScanRequest.host_ids says the same.
const maxHostSelection = 100

// PostHostsScan implements api.ServerInterface. Spec
// api-host-selection-scan.
func (h *handlers) PostHostsScan(w http.ResponseWriter, r *http.Request, _ api.PostHostsScanParams) {
	// C-01: permission before any host is read or any row is written.
	if denied := auth.EnforcePermission(w, r, auth.HostWrite); denied {
		return
	}
	if h.scanQueueKey == nil {
		writeError(w, http.StatusServiceUnavailable, "server.unavailable", "server",
			"scan queue not wired", true)
		return
	}
	ctx := r.Context()
	// The requester is the accountable user: the signed-in user on a
	// session, the token's owner on an API token. api-host-scan C-05.
	requester, ok := auth.FromContext(ctx).AccountableUser()
	if !ok {
		writeError(w, http.StatusInternalServerError, "server.internal", "server",
			"caller has no accountable user", false)
		return
	}

	hostIDs, ok := decodeHostSelection(w, r)
	if !ok {
		return
	}

	results, err := h.enqueueOnDemandScans(ctx, hostIDs, requester)
	if err != nil {
		// C-08: nothing persisted; no scan.queued was emitted.
		writeError(w, http.StatusInternalServerError, "server.internal", "server",
			"enqueue failed", true)
		return
	}

	out := api.HostSelectionScanResult{Results: make([]api.HostSelectionScanOutcome, len(results))}
	for i, res := range results {
		entry := api.HostSelectionScanOutcome{HostId: res.HostID}
		switch res.Outcome {
		case enqueueNotFound:
			// C-07: exactly host_id and outcome, nothing that tells an
			// unknown id from a soft-deleted host.
			entry.Outcome = api.HostSelectionScanOutcomeOutcomeNotFound
		default:
			entry.Outcome = api.HostSelectionScanOutcomeOutcomeQueued
			if res.Outcome == enqueueAlreadyActive {
				entry.Outcome = api.HostSelectionScanOutcomeOutcomeAlreadyActive
			}
			scanID := res.ScanID
			status := api.HostSelectionScanOutcomeStatus(res.Status)
			queuedAt := res.QueuedAt.UTC()
			entry.ScanId, entry.Status, entry.QueuedAt = &scanID, &status, &queuedAt
		}
		out.Results[i] = entry
	}
	writeJSON(w, http.StatusMultiStatus, out)
}

// decodeHostSelection reads and checks the body, C-03. It writes the 400
// and returns false when the request is refused. The order of checks is
// shape, presence, length, then each entry.
func decodeHostSelection(w http.ResponseWriter, r *http.Request) ([]uuid.UUID, bool) {
	invalidBody := func() ([]uuid.UUID, bool) {
		writeError(w, http.StatusBadRequest, "validation.invalid_body", "client",
			"body must be a JSON object with only host_ids, a list of host UUIDs", false)
		return nil, false
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		return invalidBody()
	}
	var body struct {
		HostIDs json.RawMessage `json:"host_ids"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&body); err != nil {
		return invalidBody()
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return invalidBody() // trailing data after the object
	}
	if len(body.HostIDs) == 0 || bytes.Equal(bytes.TrimSpace(body.HostIDs), []byte("null")) {
		writeErrorWithDetail(w, http.StatusBadRequest, "validation.field_required", "client",
			"host_ids is required", false, map[string]any{"field": "host_ids"})
		return nil, false
	}
	var ids []string
	if err := json.Unmarshal(body.HostIDs, &ids); err != nil {
		return invalidBody()
	}
	if len(ids) < 1 || len(ids) > maxHostSelection {
		writeErrorWithDetail(w, http.StatusBadRequest, "validation.field_range", "client",
			"host_ids must name 1 to 100 hosts", false,
			map[string]any{"field": "host_ids", "min": 1, "max": maxHostSelection, "actual": len(ids)})
		return nil, false
	}
	out := make([]uuid.UUID, len(ids))
	seen := make(map[uuid.UUID]bool, len(ids))
	for i, s := range ids {
		id, err := uuid.Parse(s)
		if err != nil || len(s) != 36 {
			return invalidBody()
		}
		if seen[id] {
			writeErrorWithDetail(w, http.StatusBadRequest, "validation.invalid_value", "client",
				"host_ids names a host more than once", false, map[string]any{"field": "host_ids"})
			return nil, false
		}
		seen[id] = true
		out[i] = id
	}
	return out, true
}
