// Host inventory CRUD admin handlers. Spec:
// specs/api/hosts.spec.yaml.

package server

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/framework"
	"github.com/Hanalyx/openwatch/internal/host"
	"github.com/Hanalyx/openwatch/internal/intelligence/discovery"
	"github.com/Hanalyx/openwatch/internal/scanruns"
	"github.com/Hanalyx/openwatch/internal/server/api"
	"github.com/google/uuid"
	openapitypes "github.com/oapi-codegen/runtime/types"
)

// GetHosts lists active hosts.
// Spec api-hosts AC-05, AC-06, AC-07.
func (h *handlers) GetHosts(w http.ResponseWriter, r *http.Request, params api.GetHostsParams) {
	if denied := auth.EnforcePermission(w, r, auth.HostRead); denied {
		return
	}
	lp := host.ListParams{}
	if params.Environment != nil {
		lp.Environment = *params.Environment
	}
	if params.Tag != nil {
		lp.Tag = *params.Tag
	}
	list, err := h.hosts.List(r.Context(), lp)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"list hosts failed", true)
		return
	}

	// Batch-load liveness + last-scan-time + compliance roll-up for
	// every host in the page — three grouped queries for the whole
	// set, no per-row N+1. Spec api-hosts v1.3.0 (liveness) + v1.5.0
	// (last_scan_at, compliance_summary C-12).
	ids := make([]uuid.UUID, len(list))
	for i, h := range list {
		ids[i] = h.ID
	}
	liveByID, err := loadHostLivenessByIDs(r.Context(), h.pool, ids)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"liveness join failed", true)
		return
	}
	lastScanByID, err := loadHostLastScanByIDs(r.Context(), h.pool, ids)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"last_scan_at join failed", true)
		return
	}
	// v1.8.0 (compliance-targets): with no explicit ?framework=, the per-host
	// compliance summary defaults to each host's EFFECTIVE TARGET, falling back
	// to the org default lens — resolved in-query by loadHostListComplianceByIDs
	// so the list column matches the host hero tile. An explicit param wins.
	listLens := ""
	if params.Framework != nil {
		listLens = *params.Framework
	}
	orgDefault := ""
	if listLens == "" && h.sysCfg != nil {
		if cfg, cerr := h.sysCfg.LoadCompliance(r.Context()); cerr == nil {
			orgDefault = cfg.DefaultFramework
		}
	}
	complianceByID, err := loadHostListComplianceByIDs(r.Context(), h.pool, ids, listLens, orgDefault)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"compliance summary join failed", true)
		return
	}
	latestScanByID, err := loadHostLatestScanIDByIDs(r.Context(), h.pool, ids)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"latest_scan_id join failed", true)
		return
	}
	// v1.7.0 — in-flight scan state per host (queued/running), one grouped
	// query over the scan_runs_active partial index. Spec api-hosts C-14.
	activeScanByID, err := scanruns.ActiveByHostIDs(r.Context(), h.pool, ids)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"scan_state join failed", true)
		return
	}

	out := make([]api.HostListItem, len(list))
	for i, item := range list {
		out[i] = hostListItem(item, liveByID[item.ID], lastScanByID[item.ID],
			complianceByID[item.ID], latestScanByID[item.ID], activeScanByID[item.ID])
	}
	writeJSON(w, http.StatusOK, api.HostListResponse{Hosts: out})
}

// PostHosts creates a host.
// Spec api-hosts AC-01, AC-03, AC-04.
func (h *handlers) PostHosts(w http.ResponseWriter, r *http.Request) {
	if denied := auth.EnforcePermission(w, r, auth.HostWrite); denied {
		return
	}
	var req api.HostCreateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"hostname and ip_address are required", false)
		return
	}
	params := host.CreateParams{
		Hostname:  req.Hostname,
		IPAddress: req.IpAddress,
	}
	if req.Port != nil {
		params.Port = *req.Port
	}
	if req.DisplayName != nil {
		params.DisplayName = *req.DisplayName
	}
	if req.Description != nil {
		params.Description = *req.Description
	}
	if req.Environment != nil {
		params.Environment = *req.Environment
	}
	if req.Tags != nil {
		params.Tags = *req.Tags
	}
	if req.GroupId != nil {
		u := uuid.UUID(*req.GroupId)
		params.GroupID = &u
	}
	if req.Username != nil {
		params.Username = *req.Username
	}
	if creator := h.identityUUID(r); creator != nil {
		params.CreatedBy = *creator
	}
	created, err := h.hosts.CreateHost(r.Context(), params)
	if err != nil {
		switch {
		case errors.Is(err, host.ErrInvalidHost):
			writeError(w, http.StatusBadRequest, "hosts.invalid_input", "client",
				"hostname, ip_address, or port is invalid", false)
		case errors.Is(err, host.ErrDuplicateHost):
			writeError(w, http.StatusConflict, "hosts.duplicate", "client",
				"hostname already exists in this environment", false)
		case errors.Is(err, host.ErrInvalidCreator):
			writeError(w, http.StatusBadRequest, "hosts.invalid_creator", "client",
				"created_by user does not exist", false)
		default:
			writeError(w, http.StatusInternalServerError, "server.error", "server",
				err.Error(), true)
		}
		return
	}
	emitCallerAudit(r, audit.HostCreated, auditTarget{Type: auditResourceHost, ID: created.ID.String()}, map[string]any{
		"hostname":    created.Hostname,
		"environment": created.Environment,
	})
	h.publishHostChange(r.Context(), created.ID, eventbus.HostChangeCreated)

	// Spec system-host-discovery v1.1.0 AC-13: auto-enqueue a
	// host.discovery job only when DiscoveryConfig.DetectOnFirstContact
	// is true (the default). When false, the host stays at
	// hosts.os_discovered_at NULL and the discovery scheduler or an
	// explicit operator click picks it up later. Failure to load the
	// config does NOT block host creation — fall back to the v1.0.0
	// behavior (always enqueue) so a degraded systemconfig path can't
	// silently disable first-contact discovery.
	enqueueDiscovery := true
	if h.sysCfg != nil {
		if cfg, err := h.sysCfg.LoadDiscovery(r.Context()); err == nil {
			enqueueDiscovery = cfg.DetectOnFirstContact && !cfg.MaintenanceGlobal
		} else {
			slog.WarnContext(r.Context(), "discovery: config load failed; defaulting to enqueue",
				slog.String("err", err.Error()))
		}
	}
	if enqueueDiscovery {
		if _, err := discovery.Enqueue(r.Context(), h.pool, created.ID, time.Now()); err != nil {
			slog.WarnContext(r.Context(), "discovery: enqueue failed after host create",
				slog.String("host_id", created.ID.String()),
				slog.String("err", err.Error()),
			)
		}
	}

	writeJSON(w, http.StatusCreated, hostResponse(created))
}

// GetHostByID fetches a host with liveness + compliance_summary enrichment.
// Spec api-hosts AC-08, AC-13, AC-14, AC-15, AC-16, AC-17, AC-18.
func (h *handlers) GetHostByID(w http.ResponseWriter, r *http.Request, id openapitypes.UUID, params api.GetHostByIDParams) {
	if denied := auth.EnforcePermission(w, r, auth.HostRead); denied {
		return
	}
	ctx := r.Context()
	hostID := uuid.UUID(id)

	got, err := h.hosts.GetByID(ctx, hostID)
	if err != nil {
		if errors.Is(err, host.ErrHostNotFound) {
			writeError(w, http.StatusNotFound, "hosts.not_found", "client",
				"host not found", false)
			return
		}
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"lookup failed", true)
		return
	}

	liveness, err := loadHostLiveness(ctx, h.pool, hostID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"liveness lookup failed", true)
		return
	}
	// v1.2.0: optional ?framework= filters the compliance_summary;
	// liveness is unaffected (spec C-07). Phase 3 (compliance-targets): when no
	// explicit lens is requested, the summary defaults to the host's EFFECTIVE
	// TARGET (per-host or site-group target, else the org default) instead of
	// All rules, so a targeted host's score reflects its standard by default.
	var lens string
	if params.Framework != nil {
		lens = *params.Framework
	} else if cfg, cerr := h.sysCfg.LoadCompliance(ctx); cerr == nil {
		if eff, eerr := framework.NewService(h.pool).EffectiveTarget(ctx, hostID, cfg.DefaultFramework); eerr == nil {
			lens = eff
		}
	}
	summary, err := loadHostComplianceSummary(ctx, h.pool, hostID, lens)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"compliance summary lookup failed", true)
		return
	}

	resp := api.HostDetailResponse{
		Host:              hostResponse(got),
		Liveness:          bindHostLiveness(got, liveness),
		ComplianceSummary: summary,
	}
	// v1.7.0 — last_scan_at (MAX host_rule_state.last_checked_at) + in-flight
	// scan_state (queued/running) so the detail hero shows a real "LAST SCAN"
	// timestamp and a live "Running"/"Queued" badge. Spec api-hosts C-14.
	if lastScanByID, err := loadHostLastScanByIDs(ctx, h.pool, []uuid.UUID{hostID}); err != nil {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"last_scan_at lookup failed", true)
		return
	} else if ls, ok := lastScanByID[hostID]; ok {
		resp.LastScanAt = &ls
	}
	if active, err := scanruns.ActiveForHost(ctx, h.pool, hostID); err == nil {
		s := api.HostDetailResponseScanState(active.Status)
		resp.ScanState = &s
	} else if !errors.Is(err, scanruns.ErrNotFound) {
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"scan state lookup failed", true)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// PatchHostByID updates mutable host fields.
// Spec api-hosts AC-09, AC-10.
func (h *handlers) PatchHostByID(w http.ResponseWriter, r *http.Request, id openapitypes.UUID) {
	if denied := auth.EnforcePermission(w, r, auth.HostWrite); denied {
		return
	}
	var req api.HostUpdateRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"malformed request body", false)
		return
	}
	params := host.UpdateParams{
		IPAddress:   req.IpAddress,
		Port:        req.Port,
		DisplayName: req.DisplayName,
		Description: req.Description,
		Environment: req.Environment,
		Tags:        req.Tags,
		Username:    req.Username,
	}
	if req.GroupId != nil {
		u := uuid.UUID(*req.GroupId)
		params.GroupID = &u
	}
	updated, err := h.hosts.UpdateHost(r.Context(), uuid.UUID(id), params)
	if err != nil {
		switch {
		case errors.Is(err, host.ErrInvalidHost):
			writeError(w, http.StatusBadRequest, "hosts.invalid_input", "client",
				"updated values failed validation", false)
		case errors.Is(err, host.ErrDuplicateHost):
			writeError(w, http.StatusConflict, "hosts.duplicate", "client",
				"hostname already exists in this environment", false)
		case errors.Is(err, host.ErrHostNotFound):
			writeError(w, http.StatusNotFound, "hosts.not_found", "client",
				"host not found", false)
		default:
			writeError(w, http.StatusInternalServerError, "server.error", "server",
				err.Error(), true)
		}
		return
	}
	emitCallerAudit(r, audit.HostUpdated, auditTarget{Type: auditResourceHost, ID: updated.ID.String()}, nil)
	h.publishHostChange(r.Context(), updated.ID, eventbus.HostChangeUpdated)
	writeJSON(w, http.StatusOK, hostResponse(updated))
}

// PostHostTarget sets or clears the host's own compliance target framework
// (the per-host override that wins over any site-group target). host:write.
// Spec api-hosts, system-compliance-lens.
func (h *handlers) PostHostTarget(w http.ResponseWriter, r *http.Request, id openapitypes.UUID) {
	if denied := auth.EnforcePermission(w, r, auth.HostWrite); denied {
		return
	}
	var req api.HostTargetRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"malformed request body", false)
		return
	}
	updated, err := h.hosts.SetTarget(r.Context(), uuid.UUID(id), req.TargetFramework)
	if err != nil {
		switch {
		case errors.Is(err, host.ErrInvalidTarget):
			writeError(w, http.StatusBadRequest, "hosts.invalid_input", "client",
				"target_framework is too long or has invalid characters", false)
		case errors.Is(err, host.ErrHostNotFound):
			writeError(w, http.StatusNotFound, "hosts.not_found", "client",
				"host not found", false)
		default:
			writeError(w, http.StatusInternalServerError, "server.error", "server",
				err.Error(), true)
		}
		return
	}
	emitCallerAudit(r, audit.HostUpdated, auditTarget{Type: auditResourceHost, ID: updated.ID.String()}, nil)
	h.publishHostChange(r.Context(), updated.ID, eventbus.HostChangeUpdated)
	writeJSON(w, http.StatusOK, hostResponse(updated))
}

// DeleteHostByID soft-deletes a host.
// Spec api-hosts AC-11, AC-12.
func (h *handlers) DeleteHostByID(w http.ResponseWriter, r *http.Request, id openapitypes.UUID) {
	if denied := auth.EnforcePermission(w, r, auth.HostDelete); denied {
		return
	}
	if err := h.hosts.SoftDelete(r.Context(), uuid.UUID(id)); err != nil {
		if errors.Is(err, host.ErrHostNotFound) {
			writeError(w, http.StatusNotFound, "hosts.not_found", "client",
				"host not found", false)
			return
		}
		writeError(w, http.StatusInternalServerError, "server.error", "server",
			"delete failed", true)
		return
	}
	emitCallerAudit(r, audit.HostDeleted, auditTarget{Type: auditResourceHost, ID: id.String()}, nil)
	h.publishHostChange(r.Context(), uuid.UUID(id), eventbus.HostChangeDeleted)
	w.WriteHeader(http.StatusNoContent)
}

// hostResponse maps host.Host into the wire shape.
func hostResponse(h host.Host) api.HostResponse {
	desc := h.Description
	displayName := h.DisplayName
	env := h.Environment
	username := h.Username
	tags := h.Tags
	createdBy := openapitypes.UUID(h.CreatedBy)
	var groupID *openapitypes.UUID
	if h.GroupID != nil {
		u := openapitypes.UUID(*h.GroupID)
		groupID = &u
	}
	maint := h.MaintenanceMode
	prio := h.CheckPriority
	return api.HostResponse{
		ObservationAttempts: apiObservationAttempts(h.Observations),
		Id:                  openapitypes.UUID(h.ID),
		Hostname:            h.Hostname,
		IpAddress:           h.IPAddress,
		Port:                h.Port,
		DisplayName:         &displayName,
		Description:         &desc,
		Environment:         env,
		Tags:                &tags,
		GroupId:             groupID,
		Username:            &username,
		CreatedBy:           &createdBy,
		CreatedAt:           &h.CreatedAt,
		UpdatedAt:           &h.UpdatedAt,
		MaintenanceMode:     &maint,
		CheckPriority:       &prio,
		// v1.4.0 — denormalized OS fields. Pre-Discovery these are nil
		// (host.Host's *string pointers), which JSON-encodes to null —
		// keys always present per spec AC-20.
		OsFamily:           h.OSFamily,
		OsVersion:          h.OSVersion,
		Architecture:       h.Architecture,
		PlatformIdentifier: h.PlatformIdentifier,
		OsDiscoveredAt:     h.OSDiscoveredAt,
		// Phase 3 (compliance-targets) — the host's own target framework
		// (nil = inherit). omitempty: absent when unset. Spec api-hosts.
		TargetFramework: h.TargetFramework,
	}
}

// hostListItem builds the list-page item: every HostResponse field
// plus an optional liveness sub-object joined from host_liveness, an
// optional last_scan_at timestamp from MAX(host_rule_state.last_checked_at),
// and an optional compliance roll-up (api-hosts v1.5.0 C-12). All
// three may be nil — never probed and never scanned, respectively.
func hostListItem(h host.Host, liveness *api.HostLiveness, lastScan time.Time,
	compliance *api.HostListComplianceSummary, latestScanID uuid.UUID,
	scanState scanruns.Status) api.HostListItem {
	desc := h.Description
	displayName := h.DisplayName
	env := h.Environment
	username := h.Username
	tags := h.Tags
	createdBy := openapitypes.UUID(h.CreatedBy)
	var groupID *openapitypes.UUID
	if h.GroupID != nil {
		u := openapitypes.UUID(*h.GroupID)
		groupID = &u
	}
	maint := h.MaintenanceMode
	prio := h.CheckPriority
	item := api.HostListItem{
		ObservationAttempts: apiObservationAttempts(h.Observations),
		Id:                  openapitypes.UUID(h.ID),
		Hostname:            h.Hostname,
		IpAddress:           h.IPAddress,
		Port:                h.Port,
		DisplayName:         &displayName,
		Description:         &desc,
		Environment:         env,
		Tags:                &tags,
		GroupId:             groupID,
		Username:            &username,
		CreatedBy:           &createdBy,
		CreatedAt:           &h.CreatedAt,
		UpdatedAt:           &h.UpdatedAt,
		MaintenanceMode:     &maint,
		CheckPriority:       &prio,
		Liveness:            bindHostLiveness(h, liveness),
		// v1.5.0 — nil (null on the wire) when the host has zero
		// host_rule_state rows. Spec api-hosts C-12.
		ComplianceSummary: compliance,
		// v1.4.0 — denormalized OS fields from migration 0017.
		OsFamily:           h.OSFamily,
		OsVersion:          h.OSVersion,
		Architecture:       h.Architecture,
		PlatformIdentifier: h.PlatformIdentifier,
		OsDiscoveredAt:     h.OSDiscoveredAt,
	}
	if !lastScan.IsZero() {
		item.LastScanAt = &lastScan
	}
	// v1.6.0 — nil (null on the wire) when the host has no completed
	// scan_run. Spec api-hosts C-13.
	if latestScanID != uuid.Nil {
		u := openapitypes.UUID(latestScanID)
		item.LatestScanId = &u
	}
	// v1.7.0 — nil (null on the wire) when the host has no queued/running
	// run. Spec api-hosts C-14.
	if scanState != "" {
		s := api.HostListItemScanState(scanState)
		item.ScanState = &s
	}
	return item
}
