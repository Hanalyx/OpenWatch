package server

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Hanalyx/openwatch/internal/activity"
	"github.com/Hanalyx/openwatch/internal/alerts"
	"github.com/Hanalyx/openwatch/internal/apitoken"
	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/authpolicy"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/exception"
	"github.com/Hanalyx/openwatch/internal/fleetrollup"
	"github.com/Hanalyx/openwatch/internal/group"
	"github.com/Hanalyx/openwatch/internal/host"
	"github.com/Hanalyx/openwatch/internal/identity"
	"github.com/Hanalyx/openwatch/internal/intelligence/discovery"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/license"
	"github.com/Hanalyx/openwatch/internal/liveness"
	"github.com/Hanalyx/openwatch/internal/notification"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/policy"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/queue"
	"github.com/Hanalyx/openwatch/internal/remediation"
	"github.com/Hanalyx/openwatch/internal/report"
	"github.com/Hanalyx/openwatch/internal/reportschedule"
	"github.com/Hanalyx/openwatch/internal/scanresult"
	"github.com/Hanalyx/openwatch/internal/server/api"
	"github.com/Hanalyx/openwatch/internal/sso"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/Hanalyx/openwatch/internal/userpref"
	"github.com/Hanalyx/openwatch/internal/users"
	"github.com/Hanalyx/openwatch/internal/version"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	openapitypes "github.com/oapi-codegen/runtime/types"
)

// handlers implements api.ServerInterface for the Stage-0 endpoints.
//
// Each method is intentionally small: the heavy lifting lives in the
// middleware chain (correlation, idempotency) and the foundation
// packages (audit). The handler's job is request/response shaping and
// orchestration, nothing more.
type handlers struct {
	protection *credprotect.Process
	// serializer is the transaction source for the interactive credential
	// paths. nil means "use pool", which is what production does. Tests
	// substitute it to reach C-37's unknown-commit branch, which no SQL
	// failure can produce: every SQL error carries a SQLSTATE and is
	// therefore a DETERMINATE failure.
	serializer  identity.TxBeginner
	pool        *pgxpool.Pool
	users       *users.Service
	credentials *credential.Service
	hosts       *host.Service
	fleet       *fleetrollup.Service

	// Connectivity-monitor wiring. Set via (*Server).WithConnectivityConfig
	// before Run; nil in tests that don't exercise these endpoints.
	// Spec api-system-connectivity, api-host-connectivity-check.
	sysCfg  *systemconfig.Store
	liveSvc *liveness.Service

	// SSE fan-out. Set via (*Server).WithEventBus before Run; nil
	// disables the live-events stream (tests + early-boot phases).
	// Spec api-events-stream (Track B).
	bus *eventbus.Bus

	// shutdown is closed when the HTTP server begins graceful shutdown
	// (srv.RegisterOnShutdown in New). Long-lived streams select on it,
	// because http.Server.Shutdown does not cancel request contexts and an
	// open stream never goes idle. nil (handlers built in tests) never
	// fires. Spec system-http-server C-16.
	shutdown <-chan struct{}

	// Discovery wiring. Set via (*Server).WithDiscovery; nil in tests
	// that don't exercise /hosts/{id}/discovery:run.
	// Spec system-host-discovery.
	discoSvc *discovery.Service

	// Alerts lifecycle. Set via (*Server).WithAlerts; nil in tests
	// that don't exercise /alerts.
	// Spec system-alerts + api-alerts.
	alertsSvc *alerts.Service

	// Activity feed. Set via (*Server).WithActivity; nil in tests
	// that don't exercise /activity.
	// Spec system-activity + api-activity.
	activitySvc *activity.Service

	// On-demand scan enqueue. Set via (*Server).WithScanQueue; nil
	// disables POST /hosts/{id}/scans (503), e.g. in tests that don't
	// exercise it. The key is scheduler.DeriveQueueKey output — the
	// same HMAC key the worker verifies. Spec api-host-scan.
	scanQueueKey []byte

	// Compliance exception governance service. Set via
	// (*Server).WithExceptions; nil makes the exception endpoints 503.
	exceptionSvc *exception.Service

	// Remediation governance service (free core: request/approve/reject +
	// projected lift). Set via (*Server).WithRemediation; nil makes the
	// remediation endpoints 503. Spec api-remediation.
	remediationSvc *remediation.Service
	mutationStore  *protectedmutation.Store
	// remediationPlan previews what a fix would do, without changing the host.
	// Nil when the Kensa rule corpus is unavailable, which makes the plan
	// endpoint 503 rather than pretending the preview is empty. Spec
	// api-remediation.
	remediationPlan kensa.PlanFunc
	readCoordinator *kensa.ReadCoordinator
	// remediationUnavailable holds the stable code for why Kensa's
	// remediation cannot run, or "". serve's boot store check sets it in the
	// background while GetHealth reads it. Spec api-health AC-07.
	remediationUnavailable atomic.Pointer[string]

	// Host group service (sites + OS categories). Set via
	// (*Server).WithGroups; nil makes the group endpoints 503.
	// Spec api-groups.
	groupSvc *group.Service

	// Reports library service. Set via (*Server).WithReports; nil makes
	// the report endpoints 503. Spec api-reports.
	reportSvc *report.Service

	// Report schedule service. Set via (*Server).WithReportSchedules; nil
	// makes the schedule endpoints 503. Spec system-report-schedule.
	reportScheduleSvc *reportschedule.Service

	// Durable per-scan results reader. Set via (*Server).WithScanResults;
	// nil makes the /api/v1/scans endpoints 503. Spec api-scans.
	scanResultSvc *scanresult.Reader

	// Kensa variable catalog (corpus-used template variables). Set via
	// (*Server).WithVariableCatalog; nil renders an empty variables
	// list and rejects every override name.
	varCatalog *kensa.VariableCatalog

	// Kensa rule catalog. Set via (*Server).WithRuleCatalog; nil is
	// fine — the failed-rules endpoint falls back to rule ids for
	// titles. Spec api-host-compliance.
	ruleCatalog *kensa.RuleCatalog

	// Kensa rule library (full normalized corpus). Set via
	// (*Server).WithRuleLibrary; nil makes /api/v1/rules 503. Spec api-rules.
	ruleLibrary *kensa.RuleLibrary

	// Notification-channel CRUD + test. Set via (*Server).WithNotifications;
	// nil makes the /api/v1/notifications endpoints 503. Spec api-notifications.
	notificationSvc *notification.Service

	// In-app notification feed (the bell). Set via (*Server).WithNotifyFeed;
	// nil makes the bell endpoints 503. Spec system-notifications.
	notifyFeed *notifyfeed.Store

	// API service-account tokens. Always wired in server.New (it only
	// wraps the pool), so the /api/v1/tokens endpoints are never 503.
	// Spec api-tokens.
	apiTokenSvc *apitoken.Service

	// Workspace authentication policy (require-MFA, session timeouts).
	// Always wired in server.New (it only wraps the pool), so the
	// /api/v1/auth-policy endpoints are never 503. Spec api-auth-policy.
	authPolicySvc *authpolicy.Service

	// SSO (OIDC) providers + sign-in flow. Always wired in server.New (it
	// wraps the pool + the mandated outbound client). Spec api-sso.
	ssoSvc *sso.Service

	// Per-user UI preferences (users.preferences JSONB). Always wired in
	// newHandlers (it only wraps the pool), so /users/me/preferences is
	// never 503. Spec system-user-preferences + api-user-preferences.
	userPrefSvc *userpref.Service
}

// newHandlers constructs the ServerInterface implementation. The user
// service is built off the same pool; production passes a real breach
// corpus if one is configured, tests can pass nil.
func newHandlers(pool *pgxpool.Pool) *handlers {
	return &handlers{
		pool:        pool,
		users:       users.NewService(pool, identity.DefaultBreachCorpus()),
		credentials: credential.NewService(pool),
		hosts:       host.NewService(pool),
		fleet:       fleetrollup.NewService(pool),
		userPrefSvc: userpref.NewService(pool),
	}
}

// GetHealth implements api.ServerInterface.GetHealth.
// Spec: specs/api/health.spec.yaml.
func (h *handlers) GetHealth(w http.ResponseWriter, r *http.Request) {
	// 2-second timeout per spec constraint.
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()

	db := h.pool.Ping(ctx) == nil

	if !db {
		writeError(w, http.StatusServiceUnavailable, "server.unavailable", "server",
			"database is not reachable", true)
		return
	}
	if h.protection == nil || !h.protection.Status().Available {
		writeError(w, http.StatusServiceUnavailable, "server.unavailable", "server",
			"credential protection is unavailable", true)
		return
	}

	// Degraded, not 503: scans, reads and the UI still work, so the service
	// stays in rotation, but a probe can see that remediation cannot run. The
	// cause stays in the boot log; this body is anonymous. Spec api-health
	// AC-07.
	status := api.HealthResponseStatusHealthy
	if code := h.remediationUnavailable.Load(); code != nil && *code != "" {
		status = api.HealthResponseStatusDegraded
	}
	writeJSON(w, http.StatusOK, api.HealthResponse{
		Status:      status,
		DbConnected: true,
		Version:     version.Version,
	})
}

// GetVersion implements api.ServerInterface.GetVersion.
// Spec: specs/api/version.spec.yaml. Anonymous, read-only build metadata — no
// DB access, no audit emit. Every field is sourced from build-time metadata
// (ldflags) or the runtime/build info; nothing is hardcoded.
func (h *handlers) GetVersion(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, api.VersionResponse{
		Openwatch: version.Version,
		Kensa:     version.Kensa(),
		Go:        version.Go(),
		Commit:    version.Commit,
		BuildTime: version.BuildTime,
	})
}

// PostDiagnosticsEcho implements api.ServerInterface.PostDiagnosticsEcho.
// Spec: specs/api/diagnostics-echo.spec.yaml.
func (h *handlers) PostDiagnosticsEcho(w http.ResponseWriter, r *http.Request, params api.PostDiagnosticsEchoParams) {
	// RBAC first, before the header check and before the body is read. A
	// successful call copies the caller's message into an audit event and,
	// via the idempotency middleware, into a stored jsonb response. The
	// message is capped at 1024 characters below, so each write is bounded,
	// but nothing bounds how many times an anonymous caller may repeat it.
	// Unbounded attacker-supplied text in the audit log is evidence
	// integrity: a compliance reviewer reads that text later as a record of
	// what happened on this deployment.
	//
	// The check has to come first. Anything that runs before it is work an
	// anonymous caller can still make the server do.
	if denied := auth.EnforcePermission(w, r, auth.SystemRead); denied {
		return
	}
	// Per spec AC-3: Idempotency-Key is required (oapi-codegen enforces
	// header presence via the params struct).
	if strings.TrimSpace(params.IdempotencyKey) == "" {
		writeError(w, http.StatusBadRequest, "idempotency.key_required", "client",
			"Idempotency-Key header is required", false)
		return
	}

	var req api.EchoRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"request body must be JSON with required field 'message'", false)
		return
	}
	if strings.TrimSpace(req.Message) == "" {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"message is required and must not be empty", false)
		return
	}
	if len(req.Message) > 1024 {
		writeError(w, http.StatusBadRequest, "validation.field_range", "client",
			"message exceeds maximum length of 1024 characters", false)
		return
	}

	corrID, _ := correlation.From(r.Context())

	// Per spec AC-6: emit exactly one audit event. Idempotency middleware
	// short-circuits replays before reaching this handler.
	eventID := uuid.Must(uuid.NewV7())
	audit.Emit(r.Context(), audit.IntegrationPluginExecuted, audit.Event{
		ID:        eventID,
		ActorType: auth.FromContext(r.Context()).AuditActor().Type, // bugs/OW-100
		ActorID:   auth.FromContext(r.Context()).AuditActor().ID,
		Action:    audit.IntegrationPluginExecuted, // placeholder until diagnostics.* code exists
		Detail: audit.MakeDetail(map[string]interface{}{
			"endpoint": "diagnostics:echo",
			"message":  req.Message,
			"actor":    "stage-0-demo",
		}),
	})

	auditUUID := openapitypes.UUID(eventID)
	writeJSON(w, http.StatusOK, api.EchoResponse{
		Echoed:        req.Message,
		CorrelationId: corrID,
		AuditEventId:  &auditUUID,
	})
}

// licensePublicFields is the allowlist of LicenseStateResponse properties an
// anonymous caller may read. GET /license is deliberately reachable without
// credentials, because the SPA has to lock or unlock controls before anyone
// logs in.
//
// A field belongs here only if it passes both halves of the C-06 rule. A
// pre-login screen must NEED it to lock or unlock a control, and it must not
// be a customer or infrastructure fact: not the buyer, not the contract, not
// how we sign, not what this host's clock did. Three fields pass, and GET
// /capabilities already publishes the same three anonymously and on purpose.
//
// Everything else takes system:read, including in_grace_period. That one is
// operationally harmless, but status already carries the identical fact, so a
// pre-login screen does not need it. Gating it minimizes surface and closes
// no disclosure, because status still publishes grace state anonymously here
// and on /capabilities. Spec api-license C-06 and C-09.
//
// A field that nobody has sorted into a class is gated, because this is an
// allowlist and not a redaction list. Adding a property to
// LicenseStateResponse fails AC-11 until someone answers the C-06 question on
// purpose, which is the point of the rule.
var licensePublicFields = map[string]struct{}{
	"tier":     {},
	"status":   {},
	"features": {},
}

// GetLicense returns the current runtime license state.
// Spec: specs/api/license.spec.yaml AC-1, AC-2, AC-3, AC-11 through AC-14.
func (h *handlers) GetLicense(w http.ResponseWriter, r *http.Request) {
	state := license.CurrentState()

	resp := api.LicenseStateResponse{
		Tier:     api.LicenseStateResponseTier(license.TierFree),
		Status:   api.LicenseStateResponseStatus(license.StatusNoLicense),
		Features: stageZeroFreeFeatures(),
	}

	if state != nil && state.License != nil {
		lic := state.License
		resp.Tier = api.LicenseStateResponseTier(lic.Tier)
		resp.Status = api.LicenseStateResponseStatus(lic.Status)
		resp.Features = featuresToStrings(lic.Features)
		// Every field is populated the same way for every caller, including
		// the booleans that are false. Whether a field is present must not
		// depend on its value, or absence becomes the disclosure. The
		// permission decides what is written out, not what is filled in.
		// Spec api-license C-07.
		resp.CustomerId = &lic.CustomerID
		exp := lic.ExpiresAt
		resp.ExpiresAt = &exp
		grace := lic.InGracePeriod
		resp.InGracePeriod = &grace
		prev := lic.UsingPrevKey
		resp.UsingPrevKey = &prev
		rollback := lic.ClockRollbackDetected
		resp.ClockRollbackDetected = &rollback
	}

	// This body varies by permission, and identity rides on either the session
	// cookie or a bearer header (internal/identity/binder.go). Say so, so that
	// a cache in front of the server cannot hand a system:read body to the
	// next anonymous caller.
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Vary", "Cookie, Authorization")

	if auth.FromContext(r.Context()).HasPermission(auth.SystemRead) {
		writeJSON(w, http.StatusOK, resp)
		return
	}
	public, err := filterToAllowlist(resp, licensePublicFields)
	if err != nil {
		// Fail loudly. Returning the empty object here would render as a
		// license state in the UI, which is the wrong kind of quiet.
		writeError(w, http.StatusInternalServerError, "server.internal", "server",
			"failed to encode license state", true)
		return
	}
	writeJSON(w, http.StatusOK, public)
}

// filterToAllowlist renders v as JSON and keeps only the top-level keys named
// in allow. It works on the encoded body rather than on the struct, so a field
// added to the struct is dropped by default whether it is a pointer, a value,
// or required by the schema.
//
// It never inspects a value, only a key, which is what keeps presence from
// encoding value. Spec api-license C-06 and C-07.
func filterToAllowlist(v interface{}, allow map[string]struct{}) (map[string]json.RawMessage, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var all map[string]json.RawMessage
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, err
	}
	out := make(map[string]json.RawMessage, len(allow))
	for k, val := range all {
		if _, ok := allow[k]; ok {
			out[k] = val
		}
	}
	return out, nil
}

// PostAdminLicenseVerify dry-run validates a JWT without installing.
// Spec: specs/api/license.spec.yaml AC-4, AC-5, AC-6.
func (h *handlers) PostAdminLicenseVerify(w http.ResponseWriter, r *http.Request) {
	// Anonymous, this is a signature and entitlement oracle on an /admin/
	// path: submit any JWT and learn whether it verifies, which tier and
	// features it carries, when it expires, and whether it was signed with the
	// previous key. That last one leaks key-rotation state. Admin read.
	if denied := auth.EnforcePermission(w, r, auth.SystemRead); denied {
		return
	}
	var req api.LicenseVerifyRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"license_jwt is required", false)
		return
	}
	if strings.TrimSpace(req.LicenseJwt) == "" {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"license_jwt must not be empty", false)
		return
	}

	lic, result, err := license.VerifyOnly(req.LicenseJwt, license.VerifyOptions{})
	resp := api.LicenseVerifyResponse{
		IsValid:      result == license.VerifyValid,
		VerifyResult: string(result),
	}
	if lic != nil {
		tier := string(lic.Tier)
		resp.Tier = &tier
		feats := featuresToStrings(lic.Features)
		resp.Features = &feats
		exp := lic.ExpiresAt
		resp.ExpiresAt = &exp
		warnings := []string{}
		if lic.UsingPrevKey {
			warnings = append(warnings, "signed with previous key; rotate at next renewal")
		}
		if lic.InGracePeriod {
			warnings = append(warnings, "license expired but within 30-day grace period")
		}
		resp.Warnings = &warnings
	}
	_ = err // surfaced via verify_result, not response body
	writeJSON(w, http.StatusOK, resp)
}

// PostDiagnosticsPremiumEcho is the Stage-0 license-gated demo endpoint.
// Both gates run inside the handler, because oapi-codegen-mounted routes
// can't easily take per-route middleware: auth.EnforcePermission for RBAC,
// then license.EnforceFeature for the premium_diagnostics entitlement.
//
// Spec: specs/api/license.spec.yaml AC-7, AC-9, AC-15, AC-16, AC-19.
func (h *handlers) PostDiagnosticsPremiumEcho(w http.ResponseWriter, r *http.Request, params api.PostDiagnosticsPremiumEchoParams) {
	// RBAC first, entitlement second. License state is process-global, so a
	// feature check alone lets any anonymous caller through on a licensed box.
	// Running RBAC first also keeps the 402 from doubling as an entitlement
	// oracle: a caller who fails RBAC gets 401 or 403 and learns nothing about
	// what this deployment is licensed for. Spec api-license C-05.
	if denied := auth.EnforcePermission(w, r, auth.SystemRead); denied {
		return
	}
	if license.EnforceFeature(w, r, license.PremiumDiagnostics) {
		return
	}
	if strings.TrimSpace(params.IdempotencyKey) == "" {
		writeError(w, http.StatusBadRequest, "idempotency.key_required", "client",
			"Idempotency-Key header is required", false)
		return
	}

	var req api.EchoRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"request body must include 'message'", false)
		return
	}
	// Cap the message the way /diagnostics:echo does. The message is copied
	// into an audit event, and it is echoed back in a response the idempotency
	// middleware persists as jsonb. Nothing else in the server limits the size
	// of a request body, so without this cap both stores take whatever the
	// caller sends, and a compliance reviewer later reads that text as
	// evidence. The cap is independent of the RBAC gate above: RBAC alone
	// still lets any system:read caller make the write. Spec api-license C-10.
	if len(req.Message) > 1024 {
		writeError(w, http.StatusBadRequest, "validation.field_range", "client",
			"message exceeds maximum length of 1024 characters", false)
		return
	}

	corrID, _ := correlation.From(r.Context())

	eventID := uuid.Must(uuid.NewV7())
	audit.Emit(r.Context(), audit.IntegrationPluginExecuted, audit.Event{
		ID:        eventID,
		ActorType: auth.FromContext(r.Context()).AuditActor().Type, // bugs/OW-100
		ActorID:   auth.FromContext(r.Context()).AuditActor().ID,
		Detail: audit.MakeDetail(map[string]interface{}{
			"endpoint": "diagnostics:premium-echo",
			"message":  req.Message,
			"gated_by": string(license.PremiumDiagnostics),
		}),
	})

	auditUUID := openapitypes.UUID(eventID)
	writeJSON(w, http.StatusOK, api.EchoResponse{
		Echoed:        "PREMIUM: " + req.Message,
		CorrelationId: corrID,
		AuditEventId:  &auditUUID,
	})
}

func featuresToStrings(fs []license.Feature) []string {
	out := make([]string, len(fs))
	for i, f := range fs {
		out[i] = string(f)
	}
	return out
}

// stageZeroFreeFeatures returns the free-tier feature list for the
// no-license response. Reads from the registry so adding a new free
// feature requires only a registry edit.
func stageZeroFreeFeatures() []string {
	var out []string
	for f, meta := range license.FeatureRegistry {
		if meta.Tier == license.TierFree {
			out = append(out, string(f))
		}
	}
	return out
}

// GetAuditEvents implements api.ServerInterface.GetAuditEvents.
// Spec: specs/api/audit-events-query.spec.yaml.
func (h *handlers) GetAuditEvents(w http.ResponseWriter, r *http.Request, params api.GetAuditEventsParams) {
	// The audit trail is security-sensitive (actor ids, IPs, resource ids,
	// action detail). Require audit:read; an anonymous/unauthorized caller
	// gets 403 before any query runs. Spec api-audit-events-query C-06/AC-11.
	if denied := auth.EnforcePermission(w, r, auth.AuditRead); denied {
		return
	}
	limit := int32(50)
	if params.Limit != nil {
		// Bound BEFORE narrowing to int32 — guards against negative or
		// > 2B inputs that would overflow the conversion. The contract's
		// minimum is 1: limit=0 used to reach the cursor code with no rows
		// and panic (spec api-audit-events-query C-04/AC-32, CP
		// bugs/OW-OW-180).
		v := *params.Limit
		if v < 1 || v > 200 {
			writeError(w, http.StatusBadRequest, "pagination.limit_exceeded", "client",
				"limit must be between 1 and 200", false)
			return
		}
		limit = int32(v)
	}

	// Ask for one row past the page. The extra row is never returned; it
	// only tells us another page exists, so an exactly full last page gets
	// next_cursor null instead of a cursor to an empty page (spec
	// api-audit-events-query C-02/AC-08/AC-35, CP bugs/OW-OW-182).
	rows, err := h.queryEvents(r.Context(), params, limit+1)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.internal", "server",
			"failed to query audit events", true)
		return
	}
	hasMore := len(rows) > int(limit)
	if hasMore {
		rows = rows[:limit]
	}

	items := make([]api.AuditEvent, 0, len(rows))
	for _, row := range rows {
		items = append(items, row)
	}

	resp := api.AuditEventsPage{Items: items}
	if hasMore {
		// Emit the compound keyset cursor "<ts>|<id>" of the last returned
		// row so the next page resumes after the exact boundary row (not
		// just its timestamp), matching the (occurred_at, id) ORDER BY.
		boundary := rows[len(rows)-1]
		last := boundary.OccurredAt.Format(time.RFC3339Nano) + "|" + boundary.Id.String()
		resp.NextCursor = &last
	}
	writeJSON(w, http.StatusOK, resp)
}

// parseAuditCursor splits the compound audit cursor "<RFC3339Nano>|<uuid>"
// into its timestamp + id. Returns ok=false for an empty or malformed cursor
// (a legacy timestamp-only cursor has no "|" and is rejected rather than
// degrading to the lossy timestamp-only predicate).
func parseAuditCursor(s string) (time.Time, string, bool) {
	i := strings.IndexByte(s, '|')
	if i < 0 {
		return time.Time{}, "", false
	}
	t, err := time.Parse(time.RFC3339Nano, s[:i])
	if err != nil || s[i+1:] == "" {
		return time.Time{}, "", false
	}
	return t, s[i+1:], true
}

// queryEvents reads audit_events from the DB with the given filters.
// Returns at most limit rows newest-first.
func (h *handlers) queryEvents(ctx context.Context, p api.GetAuditEventsParams, limit int32) ([]api.AuditEvent, error) {
	q := `
SELECT id, correlation_id, action, severity,
       actor_type, actor_id, actor_label, resource_type, resource_id,
       occurred_at, recorded_at, detail, redactions
FROM audit_events
WHERE 1=1
`
	args := []interface{}{}
	idx := 1
	addArg := func(condition string, val interface{}) {
		q += " AND " + strings.Replace(condition, "$N", "$"+itoa(idx), 1)
		args = append(args, val)
		idx++
	}

	if p.Action != nil && *p.Action != "" {
		addArg("action = $N", *p.Action)
	}
	if p.CorrelationId != nil && *p.CorrelationId != "" {
		addArg("correlation_id = $N", *p.CorrelationId)
	}
	if p.ActorType != nil && *p.ActorType != "" {
		addArg("actor_type = $N", *p.ActorType)
	}
	if p.ResourceType != nil && *p.ResourceType != "" {
		addArg("resource_type = $N", *p.ResourceType)
	}
	if p.ResourceId != nil && *p.ResourceId != "" {
		addArg("resource_id = $N", *p.ResourceId)
	}
	if p.Since != nil {
		addArg("occurred_at >= $N", *p.Since)
	}
	if p.Until != nil {
		addArg("occurred_at < $N", *p.Until)
	}
	// Compound keyset cursor (occurred_at, id) matching ORDER BY occurred_at
	// DESC, id DESC — a row sharing the boundary occurred_at is NOT dropped on
	// the next page (a timestamp-only cursor + strict `<` silently skipped it).
	if p.Cursor != nil && *p.Cursor != "" {
		if ts, id, ok := parseAuditCursor(*p.Cursor); ok {
			q += " AND (occurred_at, id) < ($" + itoa(idx) + "::timestamptz, $" + itoa(idx+1) + "::uuid)"
			args = append(args, ts, id)
			idx += 2
		}
	}

	q += " ORDER BY occurred_at DESC, id DESC LIMIT $" + itoa(idx)
	args = append(args, limit)

	rows, err := h.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []api.AuditEvent
	for rows.Next() {
		var (
			ev           api.AuditEvent
			id           uuid.UUID
			severity     *string
			actorID      *string
			actorLabel   *string
			resourceType *string
			resourceID   *string
			detailBytes  []byte
			redactions   []string
		)
		if err := rows.Scan(
			&id, &ev.CorrelationId, &ev.Action, &severity,
			&ev.ActorType, &actorID, &actorLabel, &resourceType, &resourceID,
			&ev.OccurredAt, &ev.RecordedAt, &detailBytes, &redactions,
		); err != nil {
			return nil, err
		}
		ev.Id = id
		ev.Severity = severity
		ev.ActorId = actorID
		ev.ActorLabel = actorLabel
		ev.ResourceType = resourceType
		ev.ResourceId = resourceID
		// Server-rendered readable sentence so every audit surface shows
		// "<actor> <predicate>" instead of the raw dotted action code. Reuses
		// the same formatter the activity feed's audit leg uses.
		al, rt := "", ""
		if actorLabel != nil {
			al = *actorLabel
		}
		if resourceType != nil {
			rt = *resourceType
		}
		msg, _ := activity.FormatAudit(ev.Action, al, ev.ActorType, rt)
		ev.Message = &msg
		if len(detailBytes) > 0 {
			var d map[string]interface{}
			if err := json.Unmarshal(detailBytes, &d); err == nil {
				ev.Detail = &d
			}
		}
		// The column is NULL when the writer scrubbed nothing; the contract
		// declares redactions a non-nullable array, so send [] rather than
		// null (spec api-audit-events-query C-05/AC-34, CP bugs/OW-OW-181).
		if redactions == nil {
			redactions = []string{}
		}
		ev.Redactions = &redactions
		out = append(out, ev)
	}
	return out, rows.Err()
}

// writeJSON writes a JSON response with status code; Content-Type is set
// explicitly so the idempotency middleware's recorder captures it.
func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	body, err := json.Marshal(v)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "server.internal", "server",
			"failed to encode response", true)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// writeError emits the canonical error envelope per api/error_codes.yaml.
// error.correlation_id is the response's X-Correlation-Id, omitted when
// that header is empty (spec system-http-server C-15).
func writeError(w http.ResponseWriter, status int, code, fault, msg string, retryable bool) {
	env := api.ErrorEnvelope{}
	env.Error.Code = code
	env.Error.Fault = api.ErrorEnvelopeErrorFault(fault)
	env.Error.Retryable = retryable
	env.Error.HumanMessage = msg
	if id := responseCorrelationID(w); id != "" {
		env.Error.CorrelationId = &id
	}
	body, _ := json.Marshal(env)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// responseCorrelationID is the X-Correlation-Id that
// correlation.HTTPMiddleware, first in the chain, set on the response
// before any handler ran. The middleware sets only a value that passed
// correlation.SanitizeOrGenerate (at most 64 of [A-Za-z0-9_-]) or one it
// generated, so an envelope that repeats it repeats nothing unchecked.
// Empty when the writer is reached without the middleware.
func responseCorrelationID(w http.ResponseWriter) string {
	return w.Header().Get(correlation.HeaderName)
}

// itoa avoids strconv for the one site we use it; small ints only.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	const digits = "0123456789"
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = digits[n%10]
		n /= 10
	}
	return string(buf[i:])
}

// PostDiagnosticsRequireHostRead is the Stage-0 RBAC demo: x-required-permission:
// host:read. Permission enforcement is inline because oapi-codegen mounts
// every handler at once; per-route chi middleware injection is awkward.
// Spec system-rbac AC-08, AC-09.
func (h *handlers) PostDiagnosticsRequireHostRead(w http.ResponseWriter, r *http.Request, _ api.PostDiagnosticsRequireHostReadParams) {
	if denied := auth.EnforcePermission(w, r, auth.HostRead); denied {
		return
	}
	requireDiagnosticEcho(w, r, h.pool, "diagnostics:require-host-read")
}

// PostDiagnosticsRequireHostWrite is the Stage-0 RBAC-denial demo used by
// DoD step 12: viewer role lacks host:write, so this 403s.
// Spec release-stage-0-signoff AC-06.
func (h *handlers) PostDiagnosticsRequireHostWrite(w http.ResponseWriter, r *http.Request, _ api.PostDiagnosticsRequireHostWriteParams) {
	if denied := auth.EnforcePermission(w, r, auth.HostWrite); denied {
		return
	}
	requireDiagnosticEcho(w, r, h.pool, "diagnostics:require-host-write")
}

// PostDiagnosticsRequireRemediationExecute is the Stage-0 demo combining
// RBAC + license: x-required-permission: remediation:execute,
// x-required-feature: premium_diagnostics. RBAC fails first (403),
// license fails second (402). Spec system-rbac AC-09, AC-10.
//
// The feature is premium_diagnostics, not remediation_execution: single-rule
// manual remediation is free, so gating this demo on it would never reach the
// 402 arm. The route declares the same (api/openapi.yaml).
func (h *handlers) PostDiagnosticsRequireRemediationExecute(w http.ResponseWriter, r *http.Request, _ api.PostDiagnosticsRequireRemediationExecuteParams) {
	if denied := auth.EnforcePermission(w, r, auth.RemediationExecute); denied {
		return
	}
	// Stage-0 walking-skeleton demo of the RBAC-then-license ordering. Since
	// remediation:execute became free core (single-rule manual remediation is
	// no longer license_gated), this demo gates on premium_diagnostics to keep
	// exercising the "RBAC passes, license fails" path (system-rbac AC-10).
	if denied := license.EnforceFeature(w, r, license.PremiumDiagnostics); denied {
		return
	}
	requireDiagnosticEcho(w, r, h.pool, "diagnostics:require-remediation-execute")
}

// requireDiagnosticEcho is the shared body for the RBAC demo endpoints.
// Returns the echoed message + audit_event_id, same shape as :echo.
func requireDiagnosticEcho(w http.ResponseWriter, r *http.Request, _ *pgxpool.Pool, endpointLabel string) {
	var req api.EchoRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"message is required", false)
		return
	}
	if strings.TrimSpace(req.Message) == "" {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"message must not be empty", false)
		return
	}
	if len(req.Message) > 1024 {
		writeError(w, http.StatusBadRequest, "validation.field_range", "client",
			"message exceeds 1024 char limit", false)
		return
	}

	corrID, _ := correlation.From(r.Context())
	eventID := uuid.Must(uuid.NewV7())
	audit.Emit(r.Context(), audit.IntegrationPluginExecuted, audit.Event{
		ID:        eventID,
		ActorType: auth.FromContext(r.Context()).AuditActor().Type, // bugs/OW-100
		ActorID:   auth.FromContext(r.Context()).AuditActor().ID,
		Action:    audit.IntegrationPluginExecuted,
		Detail: audit.MakeDetail(map[string]interface{}{
			"endpoint": endpointLabel,
			"message":  req.Message,
		}),
	})
	auditUUID := openapitypes.UUID(eventID)
	writeJSON(w, http.StatusOK, api.EchoResponse{
		Echoed:        req.Message,
		CorrelationId: corrID,
		AuditEventId:  &auditUUID,
	})
}

// GetAuthMePermissions returns the calling identity's effective permission
// list. Spec system-rbac AC-13.
func (h *handlers) GetAuthMePermissions(w http.ResponseWriter, r *http.Request) {
	id := auth.FromContext(r.Context())
	perms := id.Permissions()
	out := make([]string, len(perms))
	for i, p := range perms {
		out[i] = string(p)
	}
	// The inline struct mirrors the oapi-codegen output shape exactly;
	// the `Id` field name (not `ID`) is what the generated type expects.
	writeJSON(w, http.StatusOK, api.AuthMePermissionsResponse{
		Identity: struct {
			Id          string `json:"id"` //nolint:revive // mirrors codegen field name
			IsAnonymous bool   `json:"is_anonymous"`
			Role        string `json:"role"`
		}{
			Id:          id.ID, //nolint:revive // mirrors codegen field name
			Role:        string(id.RoleID),
			IsAnonymous: id.IsAnonymous,
		},
		Permissions: out,
	})
}

// GetAuthPermissionsRegistry returns the full registry — categories,
// permissions, and built-in roles. Spec system-rbac AC-14.
func (h *handlers) GetAuthPermissionsRegistry(w http.ResponseWriter, _ *http.Request) {
	cats := make([]api.CategoryEntry, 0, len(auth.Categories()))
	for _, id := range auth.Categories() {
		cats = append(cats, api.CategoryEntry{
			Id:          id,
			Description: auth.CategoryDescription(id),
		})
	}
	perms := make([]api.PermissionEntry, 0, len(auth.Permissions))
	for _, p := range auth.AllPermissions() {
		meta := auth.Permissions[p]
		perms = append(perms, api.PermissionEntry{
			Id:          string(p),
			Category:    meta.Category,
			Description: meta.Description,
			Dangerous:   meta.Dangerous,
		})
	}
	roles := buildRoleEntries()
	writeJSON(w, http.StatusOK, api.PermissionsRegistryResponse{
		Categories:  cats,
		Permissions: perms,
		Roles:       roles,
	})
}

// GetRoles returns the 5 built-in roles. Spec system-rbac AC-15.
func (h *handlers) GetRoles(w http.ResponseWriter, r *http.Request) {
	if denied := auth.EnforcePermission(w, r, auth.RoleRead); denied {
		return
	}
	writeJSON(w, http.StatusOK, api.AdminRolesResponse{Roles: buildRoleEntries()})
}

func buildRoleEntries() []api.RoleEntry {
	ids := auth.BuiltInRoleIDs()
	out := make([]api.RoleEntry, 0, len(ids))
	for _, id := range ids {
		def := auth.BuiltInRoles[id]
		perms := make([]string, len(def.Permissions))
		for i, p := range def.Permissions {
			perms[i] = string(p)
		}
		out = append(out, api.RoleEntry{
			Id:          string(def.ID),
			Description: def.Description,
			IsBuiltIn:   def.IsBuiltIn,
			Permissions: perms,
		})
	}
	return out
}

// PostDiagnosticsEvaluateAlert evaluates the alert_thresholds policy
// against the supplied score and returns the resulting Decision.
// Spec release-stage-0-signoff AC-08.
func (h *handlers) PostDiagnosticsEvaluateAlert(w http.ResponseWriter, r *http.Request) {
	// The reply is the deployment's own alert threshold policy, read back one
	// score at a time. An anonymous caller can walk the score from 0 to 100,
	// watch where the verdict changes, and recover the configured thresholds
	// without ever reading the policy file. The response also names the
	// policy type and the loaded version.
	//
	// policy:read, not system:read. What this route discloses is policy
	// content, and policy:read is the permission whose scope is viewing
	// active policies. system:read covers health, version and non-secret
	// configuration, and a loaded policy is neither. The sibling write path
	// POST /admin/policies:reload already uses the policy category for the
	// same object. Spec system-rbac AC-25.
	if denied := auth.EnforcePermission(w, r, auth.PolicyRead); denied {
		return
	}
	var req api.EvaluateAlertRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "validation.field_required", "client",
			"score is required", false)
		return
	}
	if req.Score < 0 || req.Score > 100 {
		writeError(w, http.StatusBadRequest, "validation.field_range", "client",
			"score must be in [0, 100]", false)
		return
	}
	d := policy.EvaluateAlert(r.Context(), policy.AlertInput{Score: req.Score})

	human := d.HumanMessage
	resp := api.PolicyDecisionResponse{
		Outcome:       string(d.Outcome),
		PolicyType:    string(d.PolicyType),
		PolicyVersion: d.PolicyVersion,
		Reason:        d.Reason,
		HumanMessage:  &human,
	}
	if d.Detail != nil {
		detail := map[string]interface{}(d.Detail)
		resp.Detail = &detail
	}
	writeJSON(w, http.StatusOK, resp)
}

// PostDiagnosticsEnqueueTestJob enqueues a diagnostics.test_job; the
// in-process worker drains it and emits diagnostics.test_job_completed
// carrying the request's correlation_id.
// Spec release-stage-0-signoff AC-10.
func (h *handlers) PostDiagnosticsEnqueueTestJob(w http.ResponseWriter, r *http.Request) {
	// This writes to the REAL job queue. Unauthenticated it is a denial-of-
	// service primitive and a source of unbounded table growth: anyone who can
	// reach the port can enqueue without limit. It is a Stage-0 walking-
	// skeleton demo, so gate it behind the same permission as any other
	// system-mutating operation.
	if denied := auth.EnforcePermission(w, r, auth.SystemConfigWrite); denied {
		return
	}
	jobID, err := queue.Enqueue(r.Context(), h.pool, "diagnostics.test_job", nil)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "queue.enqueue_failed", "server",
			err.Error(), false)
		return
	}
	corrID, _ := correlation.From(r.Context())
	writeJSON(w, http.StatusAccepted, api.EnqueueTestJobResponse{
		JobId:         openapitypes.UUID(jobID),
		CorrelationId: corrID,
	})
}

// PostAdminPoliciesReload re-reads policy files from the configured
// directory (OPENWATCH_POLICIES_DIR or /etc/openwatch/policies) and
// returns a per-type outcome map. Spec release-stage-0-signoff AC-09.
func (h *handlers) PostAdminPoliciesReload(w http.ResponseWriter, r *http.Request) {
	if denied := auth.EnforcePermission(w, r, auth.PolicyReload); denied {
		return
	}
	dir := os.Getenv("OPENWATCH_POLICIES_DIR")
	if dir == "" {
		dir = "/etc/openwatch/policies"
	}
	outcomes, err := policy.ReloadDir(r.Context(), h.pool, dir)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "policy.reload_failed", "server",
			err.Error(), false)
		return
	}
	resp := api.PoliciesReloadResponse{Outcomes: map[string]string{}}
	for typ, outcome := range outcomes {
		resp.Outcomes[string(typ)] = string(outcome)
	}
	writeJSON(w, http.StatusOK, resp)
}

// serialized returns the transaction source for credential issuance.
// Production always gets the pool; only a test substitutes it.
func (h *handlers) serialized() identity.TxBeginner {
	if h.serializer != nil {
		return h.serializer
	}
	return h.pool
}
