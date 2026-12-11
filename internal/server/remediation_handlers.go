// Remediation governance HTTP surface (free / OpenWatch Core): list / get /
// request / approve / reject / steps. Thin handlers over internal/remediation -
// RBAC + the host 404 pre-read + error-to-status mapping live here; the
// lifecycle invariants (one-open, state guards, separation of duties, the
// never-touch-a-host invariant) live in the service.
//
// The act verbs :execute and :rollback are FREE core (Tier A): they enforce the
// dangerous-but-ungated remediation:execute / remediation:rollback permission,
// guard the request's lifecycle state, and enqueue an HMAC-signed remediation
// job the worker drains (202 Accepted). :dry-run stays 501 (not yet built) but
// is no longer license-gated.
//
// Spec: specs/api/remediation.spec.yaml

package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/google/uuid"
	openapitypes "github.com/oapi-codegen/runtime/types"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/host"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/server/api"
)

// rollbackUnavailableMessage is the fixed answer to a rollback of a request
// that holds no protected rollback target.
const rollbackUnavailableMessage = "OpenWatch holds no protected record of this change that it can roll back; a change applied before protected remediation cannot be rolled back by OpenWatch"

// toAPIRemediation maps a service request to the wire shape.
func toAPIRemediation(rq remediation.Request) api.RemediationRequest {
	rebootReq := rq.RebootRequired
	txnal := rq.Transactional
	out := api.RemediationRequest{
		Id:             openapitypes.UUID(rq.ID),
		HostId:         openapitypes.UUID(rq.HostID),
		RuleId:         rq.RuleID,
		Status:         api.RemediationRequestStatus(rq.Status),
		RequestedBy:    openapitypes.UUID(rq.RequestedBy),
		RequestedAt:    rq.RequestedAt,
		ReviewedAt:     rq.ReviewedAt,
		RebootRequired: &rebootReq,
		Transactional:  &txnal,

		RollbackAvailable: rq.RollbackAvailable,
	}
	if m := rq.ProtectedMutation; m != nil {
		out.ProtectedMutation = &api.ProtectedMutationSummary{Version: api.ProtectedMutationSummaryVersion(m.Version), Kind: api.ProtectedMutationSummaryKind(m.Kind), Disposition: api.ProtectedMutationSummaryDisposition(m.Disposition), Reason: m.Reason, OriginDisposition: api.ProtectedMutationSummaryOriginDisposition(m.OriginDisposition), Progress: api.ProtectedMutationSummaryProgress(m.Progress), Unresolved: m.Unresolved}
	}
	if rq.ReviewedBy != nil {
		rb := openapitypes.UUID(*rq.ReviewedBy)
		out.ReviewedBy = &rb
	}
	if rq.ReviewNote != "" {
		n := rq.ReviewNote
		out.ReviewNote = &n
	}
	if rq.HostName != "" {
		hn := rq.HostName
		out.HostName = &hn
	}
	if rq.Mechanism != "" {
		m := rq.Mechanism
		out.Mechanism = &m
	}
	if rq.ScanRunID != nil {
		sr := openapitypes.UUID(*rq.ScanRunID)
		out.ScanRunId = &sr
	}
	if rq.Projected.CIS != nil || rq.Projected.STIG != nil || rq.Projected.NIST != nil {
		out.ProjectedLift = &api.ProjectedLift{
			Cis:  rq.Projected.CIS,
			Stig: rq.Projected.STIG,
			Nist: rq.Projected.NIST,
		}
	}
	return out
}

func toAPIStep(st remediation.Step) api.RemediationStep {
	out := api.RemediationStep{
		Id:        openapitypes.UUID(st.ID),
		RuleId:    st.RuleID,
		DryRun:    st.DryRun,
		AppliedAt: st.AppliedAt,
	}
	if st.Mechanism != "" {
		m := st.Mechanism
		out.Mechanism = &m
	}
	if len(st.Phases) > 0 {
		ph := make([]api.RemediationPhase, 0, len(st.Phases))
		for _, p := range st.Phases {
			item := api.RemediationPhase{
				Index:      p.Index,
				Mechanism:  p.Mechanism,
				Success:    p.Success,
				Capturable: p.Capturable,
				Staged:     p.Staged,
				Stranded:   p.Stranded,
			}
			if p.Detail != "" {
				d := p.Detail
				item.Detail = &d
			}
			ph = append(ph, item)
		}
		out.Phases = &ph
	}
	// Passed through without interpretation: the shape belongs to the Kensa
	// handler that captured it.
	if len(st.PreState) > 0 {
		var pre []api.RemediationPreState
		if err := json.Unmarshal(st.PreState, &pre); err == nil && len(pre) > 0 {
			out.PreState = &pre
		}
	}
	if st.PhaseResult != nil {
		pr := api.RemediationStepPhaseResult(*st.PhaseResult)
		out.PhaseResult = &pr
	}
	return out
}

func writeRemediationList(w http.ResponseWriter, items []remediation.Request) {
	resp := api.RemediationRequestList{Requests: []api.RemediationRequest{}}
	for _, rq := range items {
		resp.Requests = append(resp.Requests, toAPIRemediation(rq))
	}
	writeJSON(w, http.StatusOK, resp)
}

// remediationSvcReady guards every handler: 503 when the service is not wired.
func (h *handlers) remediationSvcReady(w http.ResponseWriter) bool {
	if h.remediationSvc == nil {
		writeError(w, http.StatusServiceUnavailable, "server.unavailable", "server",
			"remediation service not wired", true)
		return false
	}
	return true
}

// mapRemediationErr translates a service error to an HTTP response. Returns
// true when it handled (wrote) the error.
func mapRemediationErr(w http.ResponseWriter, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, remediation.ErrNotFound):
		writeError(w, http.StatusNotFound, "remediation.not_found", "client",
			"remediation request not found", false)
	case errors.Is(err, remediation.ErrDuplicateOpen):
		writeError(w, http.StatusConflict, "remediation.already_open", "client",
			"an open remediation request already exists for this host and rule", false)
	case errors.Is(err, remediation.ErrWrongState):
		writeError(w, http.StatusConflict, "remediation.wrong_state", "client",
			"action not valid for the request's current state", false)
	case errors.Is(err, remediation.ErrSelfReview):
		writeError(w, http.StatusConflict, "remediation.self_review", "client",
			"the requester cannot review their own request", false)
	case errors.Is(err, remediation.ErrInvalidInput):
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"rule_id is required", false)
	default:
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"remediation operation failed", true)
	}
	return true
}

// ListRemediationRequests implements api.ServerInterface.
// Spec api-remediation AC-05.
func (h *handlers) ListRemediationRequests(
	w http.ResponseWriter, r *http.Request, params api.ListRemediationRequestsParams,
) {
	if denied := auth.EnforcePermission(w, r, auth.RemediationRead); denied {
		return
	}
	if !h.remediationSvcReady(w) {
		return
	}
	f := remediation.ListFilter{}
	if params.Status != nil {
		f.Status = remediation.Status(*params.Status)
	}
	if params.HostId != nil {
		hid := uuid.UUID(*params.HostId)
		f.HostID = &hid
	}
	if params.RuleId != nil {
		f.RuleID = *params.RuleId
	}
	if params.Limit != nil {
		f.Limit = *params.Limit
	}
	items, err := h.remediationSvc.ListRequests(r.Context(), f)
	if mapRemediationErr(w, err) {
		return
	}
	writeRemediationList(w, items)
}

// RequestRemediation implements api.ServerInterface.
// Spec api-remediation AC-01, AC-05.
func (h *handlers) RequestRemediation(w http.ResponseWriter, r *http.Request) {
	if denied := auth.EnforcePermission(w, r, auth.RemediationRequest); denied {
		return
	}
	if !h.remediationSvcReady(w) {
		return
	}
	var req api.RemediationRequestCreate
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"malformed request body", false)
		return
	}
	ctx := r.Context()
	hostID := uuid.UUID(req.HostId)
	if _, err := h.hosts.GetByID(ctx, hostID); err != nil {
		if errors.Is(err, host.ErrHostNotFound) {
			writeError(w, http.StatusNotFound, "hosts.not_found", "client", "host not found", false)
			return
		}
		writeError(w, http.StatusInternalServerError, "server.error", "server", "lookup failed", true)
		return
	}
	requestedBy, ok := h.reviewerID(w, r)
	if !ok {
		return
	}
	var scanRunID *uuid.UUID
	if req.ScanRunId != nil {
		s := uuid.UUID(*req.ScanRunId)
		scanRunID = &s
	}
	// Free-core: single-rule manual remediation is auto-approved (no separate
	// approver). Bulk/auto remediation (OpenWatch Enterprise) will request with approval
	// required via its own gated handler.
	rq, err := h.remediationSvc.Request(ctx, hostID, req.RuleId, scanRunID, requestedBy, false)
	if mapRemediationErr(w, err) {
		return
	}
	writeJSON(w, http.StatusCreated, toAPIRemediation(rq))
}

// GetRemediationRequest implements api.ServerInterface.
// Spec api-remediation AC-05.
func (h *handlers) GetRemediationRequest(w http.ResponseWriter, r *http.Request, rid openapitypes.UUID) {
	if denied := auth.EnforcePermission(w, r, auth.RemediationRead); denied {
		return
	}
	if !h.remediationSvcReady(w) {
		return
	}
	rq, err := h.remediationSvc.Get(r.Context(), uuid.UUID(rid))
	if mapRemediationErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, toAPIRemediation(rq))
}

// ListRemediationSteps implements api.ServerInterface.
// Spec api-remediation AC-05.
func (h *handlers) ListRemediationSteps(w http.ResponseWriter, r *http.Request, rid openapitypes.UUID) {
	if denied := auth.EnforcePermission(w, r, auth.RemediationRead); denied {
		return
	}
	if !h.remediationSvcReady(w) {
		return
	}
	ctx := r.Context()
	if _, err := h.remediationSvc.Get(ctx, uuid.UUID(rid)); mapRemediationErr(w, err) {
		return
	}
	steps, err := h.remediationSvc.ListSteps(ctx, uuid.UUID(rid))
	if mapRemediationErr(w, err) {
		return
	}
	resp := api.RemediationStepList{Steps: []api.RemediationStep{}}
	for _, st := range steps {
		resp.Steps = append(resp.Steps, toAPIStep(st))
	}
	writeJSON(w, http.StatusOK, resp)
}

// reviewRemediation is the shared body for approve/reject: parse rid + note,
// run the transition fn, map the result.
func (h *handlers) reviewRemediation(
	w http.ResponseWriter, r *http.Request, rid openapitypes.UUID,
	fn func(ctx context.Context, id, reviewer uuid.UUID, note string) (remediation.Request, error),
) {
	if denied := auth.EnforcePermission(w, r, auth.RemediationApprove); denied {
		return
	}
	if !h.remediationSvcReady(w) {
		return
	}
	var req api.RemediationReview
	_ = json.NewDecoder(r.Body).Decode(&req) // body optional
	note := ""
	if req.Note != nil {
		note = *req.Note
	}
	reviewer, ok := h.reviewerID(w, r)
	if !ok {
		return
	}
	rq, err := fn(r.Context(), uuid.UUID(rid), reviewer, note)
	if mapRemediationErr(w, err) {
		return
	}
	writeJSON(w, http.StatusOK, toAPIRemediation(rq))
}

// ApproveRemediation implements api.ServerInterface.
// Spec api-remediation AC-02, AC-03, AC-05.
func (h *handlers) ApproveRemediation(w http.ResponseWriter, r *http.Request, rid openapitypes.UUID) {
	h.reviewRemediation(w, r, rid, h.remediationSvc.Approve)
}

// RejectRemediation implements api.ServerInterface.
// Spec api-remediation AC-02, AC-03, AC-05.
func (h *handlers) RejectRemediation(w http.ResponseWriter, r *http.Request, rid openapitypes.UUID) {
	h.reviewRemediation(w, r, rid, h.remediationSvc.Reject)
}

// DryRunRemediation implements api.ServerInterface. Dry-run is not yet built
// (501); it requires remediation:execute but is no longer license-gated.
func (h *handlers) DryRunRemediation(w http.ResponseWriter, r *http.Request, _ openapitypes.UUID) {
	if denied := auth.EnforcePermission(w, r, auth.RemediationExecute); denied {
		return
	}
	writeError(w, http.StatusNotImplemented, "remediation.not_implemented", "server",
		"remediation dry-run is not yet implemented", false)
}

// ExecuteRemediation implements api.ServerInterface (FREE core, Tier A).
// Requires remediation:execute. The request must be in 'approved' state (409
// otherwise). Enqueues an HMAC-signed remediation job (202 Accepted); the
// worker applies the rule, records the journal, transitions executed|failed,
// and flips the rule to pass on a committed run. Spec api-remediation AC-06.
func (h *handlers) ExecuteRemediation(w http.ResponseWriter, r *http.Request, rid openapitypes.UUID) {
	if denied := auth.EnforcePermission(w, r, auth.RemediationExecute); denied {
		return
	}
	if !h.remediationSvcReady(w) {
		return
	}
	if h.scanQueueKey == nil {
		writeError(w, http.StatusServiceUnavailable, "server.unavailable", "server",
			"remediation queue not wired", true)
		return
	}
	ctx := r.Context()
	rq, err := h.remediationSvc.Get(ctx, uuid.UUID(rid))
	if mapRemediationErr(w, err) {
		return
	}
	if rq.Status != remediation.StatusApproved {
		writeError(w, http.StatusConflict, "remediation.wrong_state", "client",
			"only an approved request can be executed", false)
		return
	}

	h.enqueueProtectedMutation(w, r, rq, mutationjob.Apply)
}

// RollbackRemediation implements api.ServerInterface (FREE core, Tier A).
// Requires remediation:rollback. The request must be in 'executed' state (409
// otherwise). Enqueues a rollback job (202 Accepted). Spec api-remediation AC-06.
func (h *handlers) RollbackRemediation(w http.ResponseWriter, r *http.Request, rid openapitypes.UUID) {
	if denied := auth.EnforcePermission(w, r, auth.RemediationRollback); denied {
		return
	}
	if !h.remediationSvcReady(w) {
		return
	}
	if h.scanQueueKey == nil {
		writeError(w, http.StatusServiceUnavailable, "server.unavailable", "server",
			"remediation queue not wired", true)
		return
	}
	ctx := r.Context()
	rq, err := h.remediationSvc.Get(ctx, uuid.UUID(rid))
	if mapRemediationErr(w, err) {
		return
	}
	// Eligibility is Status.RollbackEligible, never a literal comparison: a
	// staged change is written to the host and IS reversible, so the HTTP
	// layer must accept it exactly as the worker and the UI already do. This
	// guard read `!= StatusExecuted` when 'staged' was introduced, which made
	// the Roll back button the UI offers on a staged remediation fail with a
	// 409 and stranded the change on the host.
	if !rq.Status.RollbackEligible() {
		writeError(w, http.StatusConflict, "remediation.wrong_state", "client",
			"only an executed or staged request can be rolled back", false)
		return
	}
	// The same value the read reports. It is permanent, so it answers before
	// anything retryable, including an unbound or closed mutation catalog;
	// the store checks it again under its own transaction.
	if !rq.RollbackAvailable {
		writeError(w, http.StatusConflict, "remediation.rollback_unavailable", "client", rollbackUnavailableMessage, false)
		return
	}

	h.enqueueProtectedMutation(w, r, rq, mutationjob.Rollback)
}

// writeRemediationAccepted writes the 202 envelope for a queued act. The body
// echoes the request id + the enqueued job id so the client can poll.
func (h *handlers) writeRemediationAccepted(w http.ResponseWriter, rq remediation.Request, jobID uuid.UUID) {
	writeJSON(w, http.StatusAccepted, map[string]any{
		"request_id": rq.ID.String(),
		"job_id":     jobID.String(),
		"status":     "queued",
	})
}

// actorUUID is the calling principal's id as a UUID, for the signed job
// payload: a user's id on a session, the token's own id on an API token.
// It is the audit actor only and is never written to a users column, so a
// token stays the actor rather than its owner (bugs/OW-098). A principal
// whose id is not a UUID (a Stage 0 role name) yields uuid.Nil, and the
// worker records system work rather than a fabricated user.
func actorUUID(r *http.Request) uuid.UUID {
	id, err := uuid.Parse(auth.FromContext(r.Context()).ID)
	if err != nil {
		return uuid.Nil
	}
	return id
}

// enqueueProtectedMutation records the action, v2 job and intent audit in one
// transaction. Errors expose only closed operational categories.
func (h *handlers) enqueueProtectedMutation(w http.ResponseWriter, r *http.Request, rq remediation.Request, kind mutationjob.Kind) {
	if h.mutationStore == nil || !h.mutationStore.UsesPool(h.pool) {
		writeError(w, http.StatusServiceUnavailable, "remediation.unavailable", "server", "protected mutation unavailable", true)
		return
	}
	actor := auth.FromContext(r.Context()).AuditActor()
	if actorUUID(r) == uuid.Nil {
		actor = audit.SystemActor()
	}
	result, err := h.mutationStore.Enqueue(r.Context(), protectedmutation.EnqueueRequest{RequestID: rq.ID, Kind: kind, Actor: actor})
	h.writeEnqueueOutcome(w, rq, kind, result, err)
}

// writeEnqueueOutcome answers a protected enqueue. Errors expose only closed
// operational categories.
func (h *handlers) writeEnqueueOutcome(w http.ResponseWriter, rq remediation.Request, kind mutationjob.Kind, result protectedmutation.EnqueueResult, err error) {
	switch {
	case err == nil && result.Finished != "":
		// A replay of an action that already finished is not a new acceptance.
		// Answering 202 here would tell the caller a job was queued when the
		// only job has already ended. A rollback that refused before host
		// contact never reaches this branch: Enqueue creates its next attempt.
		writeErrorDetail(w, http.StatusConflict, "remediation.already_finished", "client",
			"this "+kind.String()+" already finished with outcome "+result.Finished+" and cannot be repeated", false,
			map[string]any{"outcome": result.Finished, "action_id": result.ActionID.String(), "job_id": result.JobID.String()})
	case err == nil:
		h.writeRemediationAccepted(w, rq, result.JobID)
	case errors.Is(err, protectedmutation.ErrRollbackUnavailable):
		// Permanent, so it is checked before the catalog's retryable 503.
		writeError(w, http.StatusConflict, "remediation.rollback_unavailable", "client", rollbackUnavailableMessage, false)
	case errors.Is(err, protectedmutation.ErrCatalogUnavailable) || errors.Is(err, protectedmutation.ErrDependencyUnavailable):
		writeError(w, http.StatusServiceUnavailable, "remediation.unavailable", "server", "reviewed mutation support unavailable", true)
	case errors.Is(err, protectedmutation.ErrHostHeld) || errors.Is(err, protectedmutation.ErrTerminalConflict) || errors.Is(err, remediation.ErrWrongState):
		writeError(w, http.StatusConflict, "remediation.conflict", "client", "mutation conflicts with retained state", false)
	default:
		writeError(w, http.StatusInternalServerError, "server.error", "server", "mutation enqueue failed", true)
	}
}

// GetRemediationPlan previews what a request's fix would do, without changing
// the host.
//
// Live and uncached on purpose. A plan describes the host as it is now, and a
// remembered preview is worse than none: it would show an operator a state the
// host has since left, which is exactly the mistake Kensa's PlanStaleError
// exists to prevent on the execute side.
func (h *handlers) GetRemediationPlan(w http.ResponseWriter, r *http.Request, rid openapitypes.UUID) {
	ceiling := 60 * time.Second
	if h.readCoordinator != nil {
		ceiling = h.readCoordinator.Ceiling(kensa.PreviewRead)
	}
	budget, err := credprotect.NewReadBudget(r.Context(), ceiling)
	if err != nil {
		writePlanFailure(w, err)
		return
	}
	defer budget.Close()
	if auth.EnforcePermission(w, r, auth.RemediationRead) {
		return
	}
	if !h.remediationSvcReady(w) {
		return
	}
	ctx := budget.WorkContext()
	req, err := h.remediationSvc.Get(ctx, uuid.UUID(rid))
	if ctx.Err() != nil {
		writePlanFailure(w, ctx.Err())
		return
	}
	if mapRemediationErr(w, err) {
		return
	}
	// Not an empty plan: an empty preview reads as "this fix does nothing",
	// a different and much worse claim than "we cannot tell you yet".
	if h.remediationPlan == nil || h.readCoordinator == nil || h.protection == nil || !h.readCoordinator.UsesObservationStore(h.protection.Observations()) {
		writeError(w, http.StatusServiceUnavailable, "remediation.plan_unavailable", "server", "protected preview is unavailable on this deployment", false)
		return
	}
	operation, err := h.readCoordinator.BeginWithBudget(r.Context(), kensa.ReadRequest{ID: uuid.New(), HostID: req.HostID, RuleID: req.RuleID, Kind: kensa.PreviewRead}, budget)
	if operation != nil {
		defer operation.Close()
	}
	var plan *kensa.RemediationPlan
	if err == nil {
		plan, _, err = h.remediationPlan(operation.WorkContext(), operation)
	}
	if operation != nil {
		if _, finishErr := operation.Finish(); finishErr != nil {
			err = finishErr
		}
	}
	if err == nil && plan == nil {
		err = kensa.ErrKensaInternal
	}
	if err != nil {
		writePlanFailure(w, err)
		return
	}
	var projected api.RemediationPlan
	err = operation.Record(func(record context.Context) error {
		return h.protection.Observations().WithObservationWrite(record, operation.Origin(), func(origin credprotect.ObservationWrite) error {
			if !origin.AccountValid() || !origin.EndpointValid() {
				return credprotect.ErrAccountSnapshotChanged
			}
			projected = toAPIPlan(plan)
			return record.Err()
		})
	})
	if err != nil {
		writePlanFailure(w, err)
		return
	}
	if err = r.Context().Err(); err != nil {
		writePlanFailure(w, err)
		return
	}
	writeJSON(w, http.StatusOK, projected)
}

func toAPIPlan(p *kensa.RemediationPlan) api.RemediationPlan {
	out := api.RemediationPlan{
		RuleId:                  p.RuleID,
		Transactional:           p.Transactional,
		ControlChannelSensitive: p.ControlChannelSensitive,
		ReversibleSteps:         p.CanUndo,
		Steps:                   []api.RemediationPlanStep{},
		Undo:                    []api.RemediationPlanStep{},
		Checks: []struct {
			Name    string  `json:"name"`
			Summary *string `json:"summary,omitempty"`
		}{},
	}
	if p.PlanID != uuid.Nil {
		id := openapitypes.UUID(p.PlanID)
		out.PlanId = &id
	}
	for _, s := range p.Steps {
		out.Steps = append(out.Steps, planStep(s.Index, s.Mechanism, s.Summary, &s.Capturable))
	}
	for _, u := range p.Undo {
		out.Undo = append(out.Undo, planStep(u.Index, u.Mechanism, u.Summary, nil))
	}
	if len(p.Before) > 0 {
		before := make([]struct {
			Index     int     `json:"index"`
			Mechanism string  `json:"mechanism"`
			Summary   *string `json:"summary,omitempty"`
		}, 0, len(p.Before))
		for _, b := range p.Before {
			item := struct {
				Index     int     `json:"index"`
				Mechanism string  `json:"mechanism"`
				Summary   *string `json:"summary,omitempty"`
			}{Index: b.Index, Mechanism: b.Mechanism}
			if b.Summary != "" {
				sum := b.Summary
				item.Summary = &sum
			}
			before = append(before, item)
		}
		out.Before = &before
	}
	for _, c := range p.Checks {
		item := struct {
			Name    string  `json:"name"`
			Summary *string `json:"summary,omitempty"`
		}{Name: c.Name}
		if c.Summary != "" {
			sum := c.Summary
			item.Summary = &sum
		}
		out.Checks = append(out.Checks, item)
	}
	if len(p.Warnings) > 0 {
		wrn := p.Warnings
		out.Warnings = &wrn
	}
	if p.EstimatedSeconds > 0 {
		est := float32(p.EstimatedSeconds)
		out.EstimatedSeconds = &est
	}
	if !p.CapturedAt.IsZero() {
		at := p.CapturedAt
		out.CapturedAt = &at
	}
	return out
}

func planStep(index int, mechanism, summary string, capturable *bool) api.RemediationPlanStep {
	step := api.RemediationPlanStep{Index: index, Mechanism: mechanism}
	if summary != "" {
		s := summary
		step.Summary = &s
	}
	if capturable != nil {
		c := *capturable
		step.Capturable = &c
	}
	return step
}
