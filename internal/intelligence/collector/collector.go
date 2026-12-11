package collector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/protectedread"

	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuditEmitFunc is the audit emission seam.
type AuditEmitFunc func(ctx context.Context, code audit.Code, ev audit.Event)

// Publisher is the eventbus subset used by collector. *eventbus.Bus
// satisfies it; tests inject a recorder.
type Publisher interface {
	Publish(ctx context.Context, event eventbus.Event)
}

// Service is the OS Intelligence collector. Construct via NewService.
type Service struct {
	observationStore *credprotect.Store
	reads            *protectedread.Service
	connectivity     func(context.Context) (systemconfig.ConnectivityConfig, error)
	pool             *pgxpool.Pool
	emit             AuditEmitFunc
	bus              Publisher
}

// NewService constructs a refusing service until protected reads are supplied.
// Audit emission and event publication are optional.
func NewService(pool *pgxpool.Pool, emit AuditEmitFunc, bus Publisher) *Service {
	return &Service{pool: pool, emit: emit, bus: bus}
}

// mergeUnobserved carries forward prior values for every category the current
// cycle did not observe, so a failed or denied probe never overwrites good data
// with an empty result. An observed category keeps this cycle's value even when
// genuinely empty (a real observation). A nil Observed map treats all
// categories as unobserved — the safe default: preserve everything rather than
// blank. RebootRequired and CollectedAt always come from this cycle.
func mergeUnobserved(snap, prior Snapshot) Snapshot {
	obs := snap.Observed
	if !obs[SnapUsers] {
		snap.Users = prior.Users
	}
	if !obs[SnapGroups] {
		snap.Groups = prior.Groups
	}
	if !obs[SnapPorts] {
		snap.ListeningPorts = prior.ListeningPorts
	}
	if !obs[SnapInterfaces] {
		snap.NetworkInterfaces = prior.NetworkInterfaces
	}
	if !obs[SnapRoutes] {
		snap.Routes = prior.Routes
	}
	if !obs[SnapFirewall] {
		snap.FirewallRuleCount = prior.FirewallRuleCount
	}
	if !obs[SnapPackages] {
		snap.Packages = prior.Packages
	}
	if !obs[SnapServices] {
		snap.Services = prior.Services
	}
	if !obs[SnapKernel] {
		snap.KernelRelease = prior.KernelRelease
	}
	if !obs[SnapUptime] {
		snap.UptimeSeconds = prior.UptimeSeconds
	}
	if !obs[SnapMounts] {
		snap.Mountpoints = prior.Mountpoints
	}
	if !obs[SnapConfig] {
		snap.ConfigHashes = prior.ConfigHashes
	}
	return snap
}

// loadPriorSnapshot reads the prior cycle's snapshot from
// host_intelligence_state. Missing row → empty Snapshot.
func (s *Service) loadPriorSnapshot(ctx context.Context, hostID uuid.UUID) (Snapshot, error) {
	if s.pool == nil {
		return Snapshot{}, nil
	}
	var raw []byte
	err := s.pool.QueryRow(ctx,
		`SELECT snapshot FROM host_intelligence_state WHERE host_id = $1`,
		hostID,
	).Scan(&raw)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Snapshot{}, nil
		}
		return Snapshot{}, fmt.Errorf("collector: load prior: %w", err)
	}
	var snap Snapshot
	if uerr := json.Unmarshal(raw, &snap); uerr != nil {
		return Snapshot{}, fmt.Errorf("collector: decode prior: %w", uerr)
	}
	return snap, nil
}

// publishEvent dispatches an IntelligenceEvent to the bus.
func (s *Service) publishEvent(ctx context.Context, hostID uuid.UUID, ev Event) {
	if s.bus == nil {
		return
	}
	s.bus.Publish(ctx, eventbus.IntelligenceEvent{
		HostID:     hostID,
		Code:       string(ev.Code),
		Severity:   ev.Severity,
		Detail:     ev.Detail,
		OccurredAt: time.Now().UTC(),
	})
}

// emitAuditFor emits the audit event whose code matches the taxonomy
// entry. The audit codegen has registered each code as an audit.Code
// const; we look it up via the string-keyed Metadata map at call time
// so we don't have to hand-write a 28-case switch.
func (s *Service) emitAuditFor(ctx context.Context, hostID uuid.UUID, ev Event, corrID string) {
	if s.emit == nil {
		return
	}
	code := audit.Code(ev.Code)
	if _, ok := audit.Metadata[code]; !ok {
		return
	}
	s.emit(ctx, code, audit.Event{
		CorrelationID: corrID,
		ResourceType:  "host",
		ResourceID:    hostID.String(),
		Outcome:       audit.OutcomeSuccess,
		Detail:        audit.MakeDetail(ev.Detail),
	})
}

// parseGroupOutput parses `getent group` (group:passwd:gid:members).
func parseGroupOutput(b []byte) map[string][]string {
	out := map[string][]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) < 4 {
			continue
		}
		name := fields[0]
		members := strings.Split(fields[3], ",")

		cleaned := make([]string, 0, len(members))
		for _, m := range members {
			if m = strings.TrimSpace(m); m != "" {
				cleaned = append(cleaned, m)
			}
		}
		out[name] = cleaned
	}
	return out
}

// parseSystemctlUnits parses `systemctl list-units --type=service`.
// Each line: "name.service  loaded active running description"
func parseSystemctlUnits(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		unit, active := fields[0], fields[2]
		out[unit] = active
	}
	return out
}

// parseProcMounts parses /proc/mounts (source mountpoint fstype options 0 0).
func parseProcMounts(b []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		out[fields[1]] = fields[0]
	}
	return out
}
