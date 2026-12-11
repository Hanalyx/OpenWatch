package discovery

import (
	"context"

	"errors"

	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/auth"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	"github.com/Hanalyx/openwatch/internal/queue"

	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// JobKindHostDiscovery is the queue job kind for asynchronous Discovery
// runs. POST /api/v1/hosts auto-enqueues a job of this kind so the 201
// response returns immediately. Spec C-05 / AC-13.
const JobKindHostDiscovery = "host.discovery"

// ErrHostNotFound identifies a missing discovery target.
var ErrHostNotFound = errors.New("discovery: host not found")

// HostDiscoveryJobPayload is the JSON shape of the host.discovery job
// payload the worker reads. Carries the host id so the worker can
// invoke Service.Discover. Exported so the worker package can decode
// it without importing service internals.
type HostDiscoveryJobPayload struct {
	HostID uuid.UUID `json:"host_id"`
}

// RunDiscovery is the error-only adapter the worker uses (matches
// worker.HostDiscoveryRunner interface signature). Discards the
// SystemFacts return — the worker only cares about success / failure,
// since persist + bus + audit, and the job's completion or failure under
// its lease, are already done inside Discover.
func (s *Service) RunDiscovery(ctx context.Context, hostID uuid.UUID, lease queue.Lease) error {
	_, err := s.Discover(ctx, hostID, lease)
	return err
}

// SystemFacts is the typed bundle of every fact one Discover run
// collected. Mirrors the host_system_info column layout one-for-one so
// persist() is a straight value-to-column map.
type SystemFacts struct {
	schedule         *discoverySchedule
	ObservationTimes map[FactCategory]time.Time `json:"-"`
	// /etc/os-release
	OSName             string
	OSVersion          string
	OSVersionFull      string
	OSID               string
	OSIDLike           string
	OSPrettyName       string
	PlatformIdentifier string
	OSFamily           string // derived from OSID + OSIDLike

	// uname -srvm
	KernelName    string
	KernelRelease string
	KernelVersion string
	Architecture  string

	// /proc/meminfo (MB)
	MemTotalMB     int
	MemAvailableMB int
	SwapTotalMB    int

	// df -BG /
	DiskTotalGB int
	DiskUsedGB  int
	DiskFreeGB  int

	// hostname
	Hostname string
	FQDN     string

	// security posture
	SELinuxStatus   string
	AppArmorEnabled bool

	// firewall (may be empty when sudo unavailable)
	FirewallService string
	FirewallStatus  string

	CollectedAt time.Time

	// Observed records which fact CATEGORIES this run actually collected (the
	// probe ran and returned usable output). persist() carries forward the
	// prior stored value for any category NOT observed, so a failed or denied
	// probe never blanks previously-good data (spec C-08, v1.5.0). An observed
	// category keeps the run's values even when genuinely empty/zero — that is
	// a real observation, not a missing one.
	Observed map[FactCategory]bool

	// Attempts records WHY a non-observed category was not collected this run
	// (denied | failed | timeout), so the persisted freshness can tell an
	// operator whether a stale value is a fixable sudo denial or a transient
	// connectivity failure. Only categories that were attempted-but-not-observed
	// appear here; an observed category is absent from this map. Spec C-14,
	// v1.7.0.
	Attempts map[FactCategory]string
}

// FactCategory groups host_system_info columns by the probe that collects them,
// so persist() can merge at category granularity: an unobserved category
// retains its prior stored value rather than being overwritten with an empty
// read.
type FactCategory string

const (
	CatOSRelease FactCategory = "os_release"
	CatUname     FactCategory = "uname"
	CatMemory    FactCategory = "memory"
	CatDisk      FactCategory = "disk"
	CatHostname  FactCategory = "hostname"
	CatFQDN      FactCategory = "fqdn"
	CatSELinux   FactCategory = "selinux"
	CatAppArmor  FactCategory = "apparmor"
	CatFirewall  FactCategory = "firewall"
)

// allFactCategories is the fixed set persist stamps freshness for.
var allFactCategories = []FactCategory{
	CatOSRelease, CatUname, CatMemory, CatDisk, CatHostname,
	CatFQDN, CatSELinux, CatAppArmor, CatFirewall,
}

// freshnessEntry is one category's collection freshness, stored in the
// host_system_info.category_freshness JSONB (migration 0052).
type freshnessEntry struct {
	ObservedAt time.Time `json:"observed_at"`
	AttemptAt  time.Time `json:"attempt_at"`
	Status     string    `json:"status"`           // ok | stale
	Reason     string    `json:"reason,omitempty"` // denied | failed | timeout (stale only)
}

// AuditEmitFunc is the audit emission seam. Production wires it to
// audit.Emit; tests use a recorder that counts emissions.
type AuditEmitFunc func(ctx context.Context, code audit.Code, ev audit.Event)

// Publisher is the event-bus subset Discovery uses. The real
// *eventbus.Bus satisfies it; tests inject a recorder.
type Publisher interface {
	Publish(ctx context.Context, event eventbus.Event)
}

type Service struct {
	observationStore *credprotect.Store
	reads            *protectedread.Service
	connectivity     func(context.Context) (systemconfig.ConnectivityConfig, error)
	discoveryConfig  func(context.Context) (systemconfig.DiscoveryConfig, error)
	pool             *pgxpool.Pool
	emit             AuditEmitFunc
	bus              Publisher
	now              func() time.Time
	// runTimeout bounds one Discover run; RunTimeout unless a test sets it.
	runTimeout time.Duration
}

// NewService constructs a refusing service until protected reads are supplied.
// Audit emission and event publication are optional.
func NewService(pool *pgxpool.Pool, emit AuditEmitFunc, bus Publisher) *Service {
	return &Service{
		pool:       pool,
		emit:       emit,
		bus:        bus,
		now:        time.Now,
		runTimeout: RunTimeout,
	}
}

// WithRunTimeout overrides the bound on one Discover run (tests). It never
// exceeds RunTimeout, which must stay below StaleDeadline.
func (s *Service) WithRunTimeout(d time.Duration) *Service {
	if d > 0 && d <= RunTimeout {
		s.runTimeout = d
	}
	return s
}

// WithClock overrides the clock used for failure backoff (tests).
func (s *Service) WithClock(now func() time.Time) *Service {
	s.now = now
	return s
}

func (s *Service) clock() time.Time {
	if s.now == nil {
		return time.Now()
	}
	return s.now()
}

// readPriorFacts loads the current host_system_info row (if any) so persist can
// carry forward categories a run did not observe. ok=false means no row yet
// (first discovery), in which case there is nothing to preserve.
func readPriorFacts(ctx context.Context, tx credprotect.Reader, hostID uuid.UUID) (SystemFacts, []byte, bool, error) {
	var f SystemFacts
	var freshRaw []byte
	err := tx.QueryRow(ctx, `
		SELECT COALESCE(os_name, ''), COALESCE(os_version, ''), COALESCE(os_version_full, ''),
		       COALESCE(os_id, ''), COALESCE(os_id_like, ''), COALESCE(os_pretty_name, ''),
		       COALESCE(platform_identifier, ''), COALESCE(os_family, ''),
		       COALESCE(kernel_name, ''), COALESCE(kernel_release, ''), COALESCE(kernel_version, ''),
		       COALESCE(architecture, ''),
		       COALESCE(mem_total_mb, 0), COALESCE(mem_available_mb, 0), COALESCE(swap_total_mb, 0),
		       COALESCE(disk_total_gb, 0), COALESCE(disk_used_gb, 0), COALESCE(disk_free_gb, 0),
		       COALESCE(hostname, ''), COALESCE(fqdn, ''),
		       COALESCE(selinux_status, ''), COALESCE(apparmor_enabled, false),
		       COALESCE(firewall_service, ''), COALESCE(firewall_status, ''),
		       category_freshness, collected_at
		  FROM host_system_info WHERE host_id = $1`, hostID).Scan(
		&f.OSName, &f.OSVersion, &f.OSVersionFull, &f.OSID, &f.OSIDLike, &f.OSPrettyName,
		&f.PlatformIdentifier, &f.OSFamily,
		&f.KernelName, &f.KernelRelease, &f.KernelVersion, &f.Architecture,
		&f.MemTotalMB, &f.MemAvailableMB, &f.SwapTotalMB,
		&f.DiskTotalGB, &f.DiskUsedGB, &f.DiskFreeGB,
		&f.Hostname, &f.FQDN,
		&f.SELinuxStatus, &f.AppArmorEnabled,
		&f.FirewallService, &f.FirewallStatus,
		&freshRaw, &f.CollectedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return SystemFacts{}, nil, false, nil
	}
	if err != nil {
		return SystemFacts{}, nil, false, err
	}
	return f, freshRaw, true, nil
}

// mergeUnobserved carries forward prior values for every category the current
// run did not observe, so persist never overwrites good data with a failed or
// denied probe's empty result. A nil Observed map treats all categories as
// unobserved (the safe default: preserve everything rather than blank).
func mergeUnobserved(f *SystemFacts, prior SystemFacts) {
	if !f.Observed[CatOSRelease] {
		f.OSName, f.OSVersion, f.OSVersionFull = prior.OSName, prior.OSVersion, prior.OSVersionFull
		f.OSID, f.OSIDLike, f.OSPrettyName = prior.OSID, prior.OSIDLike, prior.OSPrettyName
		f.PlatformIdentifier, f.OSFamily = prior.PlatformIdentifier, prior.OSFamily
	}
	if !f.Observed[CatUname] {
		f.KernelName, f.KernelRelease = prior.KernelName, prior.KernelRelease
		f.KernelVersion, f.Architecture = prior.KernelVersion, prior.Architecture
	}
	if !f.Observed[CatMemory] {
		f.MemTotalMB, f.MemAvailableMB, f.SwapTotalMB = prior.MemTotalMB, prior.MemAvailableMB, prior.SwapTotalMB
	}
	if !f.Observed[CatDisk] {
		f.DiskTotalGB, f.DiskUsedGB, f.DiskFreeGB = prior.DiskTotalGB, prior.DiskUsedGB, prior.DiskFreeGB
	}
	if !f.Observed[CatHostname] {
		f.Hostname = prior.Hostname
	}
	if !f.Observed[CatFQDN] {
		f.FQDN = prior.FQDN
	}
	if !f.Observed[CatSELinux] {
		f.SELinuxStatus = prior.SELinuxStatus
	}
	if !f.Observed[CatAppArmor] {
		f.AppArmorEnabled = prior.AppArmorEnabled
	}
	if !f.Observed[CatFirewall] {
		f.FirewallService, f.FirewallStatus = prior.FirewallService, prior.FirewallStatus
	}
}

// publishBusEvent emits HostDiscovered on the eventbus. Best-effort —
// bus errors are not surfaced (matches HeartbeatPulse semantics).
func (s *Service) publishBusEvent(hostID uuid.UUID, f SystemFacts) {
	if s.bus == nil {
		return
	}
	s.bus.Publish(context.Background(), eventbus.HostDiscovered{
		HostID:       hostID,
		OSFamily:     f.OSFamily,
		OSVersion:    f.OSVersion,
		DiscoveredAt: f.CollectedAt,
	})
}

// emitAuditSuccess records host.discovery.completed for the success
// path. Per spec C-07, failure paths must NOT emit.
func (s *Service) emitAuditSuccess(ctx context.Context, hostID uuid.UUID, f SystemFacts) {
	if s.emit == nil {
		return
	}
	ev := audit.Event{
		ResourceType: "host",
		ResourceID:   hostID.String(),
		Outcome:      audit.OutcomeSuccess,
		Detail: audit.MakeDetail(map[string]any{
			"os_family":      f.OSFamily,
			"os_version":     f.OSVersion,
			"kernel_release": f.KernelRelease,
			"architecture":   f.Architecture,
			"discovered_at":  f.CollectedAt.Format(time.RFC3339Nano),
		}),
	}

	auth.RequestActor(ctx, audit.SystemActor()).Set(&ev)
	s.emit(ctx, audit.HostDiscoveryCompleted, ev)
}
