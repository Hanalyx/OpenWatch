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

	"github.com/google/uuid"
	openapitypes "github.com/oapi-codegen/runtime/types"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/host"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/server/api"
	"github.com/Hanalyx/openwatch/internal/worker"
)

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

	body := worker.MarshalRemediationJob(h.scanQueueKey, worker.RemediationPayload{
		RequestID: rq.ID,
		HostID:    rq.HostID,
		RuleID:    rq.RuleID,
		Action:    worker.RemediationActionExecute,
		ActorID:   actorUUID(r),
		ActorType: auth.FromContext(r.Context()).AuditActor().Type,
	})
	jobID, err := queue.Enqueue(ctx, h.pool, worker.RemediationJobType, body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"enqueue failed", true)
		return
	}
	h.emitRemediationActQueued(ctx, r, rq, worker.RemediationActionExecute, jobID)
	h.writeRemediationAccepted(w, rq, jobID)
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

	body := worker.MarshalRemediationJob(h.scanQueueKey, worker.RemediationPayload{
		RequestID: rq.ID,
		HostID:    rq.HostID,
		RuleID:    rq.RuleID,
		Action:    worker.RemediationActionRollback,
		ActorID:   actorUUID(r),
		ActorType: auth.FromContext(r.Context()).AuditActor().Type,
	})
	jobID, err := queue.Enqueue(ctx, h.pool, worker.RemediationJobType, body)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"enqueue failed", true)
		return
	}
	h.emitRemediationActQueued(ctx, r, rq, worker.RemediationActionRollback, jobID)
	h.writeRemediationAccepted(w, rq, jobID)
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

// emitRemediationActQueued records who asked for an execute/rollback, from
// where. The terminal remediation.executed / remediation.rolled_back audit
// follows from the worker once the job completes.
func (h *handlers) emitRemediationActQueued(ctx context.Context, r *http.Request,
	rq remediation.Request, action string, jobID uuid.UUID) {
	ident := auth.FromContext(r.Context())
	detail, _ := json.Marshal(map[string]string{
		"request_id": rq.ID.String(),
		"host_id":    rq.HostID.String(),
		"rule_id":    rq.RuleID,
		"action":     action,
		"job_id":     jobID.String(),
		"outcome":    "queued",
	})
	code := audit.RemediationExecuted
	if action == worker.RemediationActionRollback {
		code = audit.RemediationRolledBack
	}
	queued := audit.Event{
		ResourceType: "remediation_request",
		ResourceID:   rq.ID.String(),
		Detail:       detail,
	}
	ident.AuditActor().Set(&queued) // a token is api_key, not user; bugs/OW-100
	audit.Emit(ctx, code, queued)
}

// GetRemediationPlan previews what a request's fix would do, without changing
// the host.
//
// Live and uncached on purpose. A plan describes the host as it is now, and a
// remembered preview is worse than none: it would show an operator a state the
// host has since left, which is exactly the mistake Kensa's PlanStaleError
// exists to prevent on the execute side.
func (h *handlers) GetRemediationPlan(w http.ResponseWriter, r *http.Request, rid openapitypes.UUID) {
	if denied := auth.EnforcePermission(w, r, auth.RemediationRead); denied {
		return
	}
	if !h.remediationSvcReady(w) {
		return
	}
	ctx := r.Context()
	req, err := h.remediationSvc.Get(ctx, uuid.UUID(rid))
	if mapRemediationErr(w, err) {
		return
	}
	if h.remediationPlan == nil {
		// Not an empty plan. An empty preview reads as "this fix does
		// nothing", which is a different and much worse claim than "we cannot
		// tell you yet".
		//
		// The 503 names the actual cause. An unusable evidence signing key is
		// never one: planning does not sign, so the preview stays wired when
		// only the key fails (system-kensa-evidence-key C-04).
		writeError(w, http.StatusServiceUnavailable, "remediation.plan_unavailable", "server",
			planUnavailableMessage(h.remediationPlanUnavailable), false)
		return
	}

	plan, reason, planErr := h.remediationPlan(ctx, req.HostID, req.RuleID)
	if planErr != nil {
		// Planning reaches the host, so its failures are the host's, not the
		// server's. Name which one rather than returning a bare 502.
		writeError(w, http.StatusBadGateway, "remediation.plan_failed", "server",
			planFailureMessage(reason, planErr), true)
		return
	}
	writeJSON(w, http.StatusOK, toAPIPlan(plan))
}

// planUnavailableMessage names why planning is not wired on this server.
func planUnavailableMessage(code string) string {
	if code == kensa.EngineUnavailable {
		return "planning needs the Kensa engine, which could not start on this server"
	}
	return "planning needs the Kensa rule corpus, which is not loaded on this server"
}

// planFailureMessage turns a Kensa failure reason into something an operator
// can act on. The reasons are the same ones a scan reports, because planning
// takes the same path to the host.
func planFailureMessage(reason kensa.FailureReason, err error) string {
	switch reason {
	case kensa.ReasonHostKeyUnknown:
		return "the host's SSH key is not trusted yet, so planning could not connect"
	case kensa.ReasonCredentialDecryptionFailed:
		return "the stored credential for this host could not be decrypted"
	case kensa.ReasonHostBusy:
		return "the host is already running a scan or remediation; try again shortly"
	case kensa.ReasonTimeout:
		return "planning timed out reaching the host, so its current state is unknown"
	default:
		// Includes ReasonKensaError. Planning reads root-owned state over
		// SSH, so an unreachable host, a refused login and a refused sudo all
		// land here; the wrapped error carries which.
		return "could not plan against the host: " + err.Error()
	}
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
