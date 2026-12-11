// Multi-layer execution path for Service. When the operator wires
// a Pinger + credential resolver into the service (via WithPinger and
// WithCredentialResolver), tick uses the multi-layer probe and writes
// the v1.3.0 schema columns + appends a host_monitoring_history row.
//
// When no Pinger is configured (ICMP not permitted at boot, unit
// tests, …) tick falls back to the v1.2.x single-layer Probe path so
// the legacy AC tests keep running unchanged.

package liveness

import (
	"context"
	"net"
	"strconv"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/credprotect"

	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

// WithPinger returns a new Service that uses the supplied Pinger for
// ICMP layer-1 probes. A nil pinger reverts to the legacy single-layer
// SSH-only path. The receiver is not mutated.
func (s *Service) WithPinger(p *Pinger) *Service {
	out := s.shallowCopy()
	out.pinger = p
	return out
}

// WithPrivilegeProbe returns a new Service that runs the supplied
// privilege check as layer 3 of every multi-layer probe. The function
// owns credential decryption + SSH dialing — keeps the liveness
// package credential-free. A nil func disables the privilege layer.
func (s *Service) WithPrivilegeProbe(fn PrivilegeProbeFunc) *Service {
	out := s.shallowCopy()
	out.privProbe = fn
	return out
}

// WithMultiLayerThresholds tunes per-layer hysteresis. Falls back to
// DefaultMultiLayerThresholds when zero values are supplied.
func (s *Service) WithMultiLayerThresholds(t MultiLayerThresholds) *Service {
	out := s.shallowCopy()
	if t.PingFailuresToDown == 0 {
		t.PingFailuresToDown = 3
	}
	if t.SSHFailuresToCritical == 0 {
		t.SSHFailuresToCritical = 2
	}
	if t.PrivilegeFailuresToDegraded == 0 {
		t.PrivilegeFailuresToDegraded = 2
	}
	if t.SuccessesToOnline == 0 {
		t.SuccessesToOnline = 3
	}
	out.multiThresholds = t
	return out
}

// WithMonitoringHistory toggles append-only host_monitoring_history
// inserts. Off by default — turning it on adds ~1 row per probe per
// host. Retention is operator-managed via the cleanup job; see
// system-liveness-loop C-19.
func (s *Service) WithMonitoringHistory(enabled bool) *Service {
	out := s.shallowCopy()
	out.historyEnabled = enabled
	return out
}

// shallowCopy duplicates the Service into a new instance preserving
// every field, so chaining With…() calls doesn't mutate the receiver
// and each chained Service owns its own inFlight set.
func (s *Service) shallowCopy() *Service {
	out := &Service{
		pool:             s.pool,
		observationStore: s.observationStore, protectedProbe: s.protectedProbe,
		emit:            s.emit,
		bus:             s.bus,
		probeFunc:       s.probeFunc,
		timeout:         s.timeout,
		threshold:       s.threshold,
		interval:        s.interval,
		metrics:         s.metrics,
		clock:           s.clock,
		cfgLoader:       s.cfgLoader,
		pinger:          s.pinger,
		privProbe:       s.privProbe,
		multiThresholds: s.multiThresholds,
		historyEnabled:  s.historyEnabled,
	}
	if p := s.cfgPtr.Load(); p != nil {
		out.cfgPtr.Store(p)
	}
	return out
}

// multiLayerEnabled reports whether the service has been configured
// with at least a Pinger or a privilege probe. When both are nil, the
// legacy single-layer path runs unchanged.
func (s *Service) multiLayerEnabled() bool {
	return s.pinger != nil || s.protectedProbe != nil
}

// probeMultiLayerHost runs one multi-layer probe and persists the
// result. Used by tickMultiLayer. Returns (newBand, priorBand,
// changed, err) so callers can audit + publish a transition event
// without re-reading the row.
func (s *Service) probeMultiLayerHost(ctx context.Context, hostID uuid.UUID, _ string, _ int) (MonitoringState, MonitoringState, bool, error) {
	if s.pool == nil {
		return StateUnknown, StateUnknown, false, credprotect.ErrProcessUnavailable
	}
	timeout := s.effectiveTimeout()
	budget, err := credprotect.NewReadBudget(ctx, 30*time.Second+4*timeout+credprotect.RecordingReserve)
	if err != nil {
		return StateUnknown, StateUnknown, false, err
	}
	defer budget.Close()
	store := s.observationRepository()
	origin, err := store.CaptureObservation(budget.WorkContext(), credprotect.ObservationSelection{HostID: hostID, Consumer: credprotect.ObservationScheduled})
	if err != nil {
		return StateUnknown, StateUnknown, false, err
	}
	ip, port := origin.Endpoint()
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	reason := "not_attempted"
	var hints connprofile.Profile
	probe := func(ctx context.Context, _ HostID, _ string, t time.Duration) (bool, bool, error) {
		if s.protectedProbe == nil {
			reason = "protection_unavailable"
			return false, false, credprotect.ErrProcessUnavailable
		}
		observed := s.protectedProbe(ctx, origin, budget, t)
		reason = observed.Reason
		hints = observed.Hints
		return observed.Evaluation == credprotect.ObservationEvaluated, observed.OK, observed.Err
	}
	mp := NewMultiLayerProbe(s.pinger, probe, timeout)
	result := mp.Probe(budget.WorkContext(), HostID(hostID.String()), ip.String(), addr)
	if s.pinger == nil {
		result.PingOK = false
	}
	result.PrivilegeReason = reason
	result.Hints = hints
	budget.FinishWork()
	band, prior := StateUnknown, StateUnknown
	changed := false
	err = budget.Record(func(record context.Context) error {
		var e error
		band, prior, changed, e = s.saveObservation(record, store, origin, result)
		return e
	})
	if err != nil {
		return prior, prior, false, err
	}
	return band, prior, changed, nil
}

// effectiveTimeout pulls the per-probe budget from the live config
// (TimeoutSec) or falls back to DefaultProbeTimeout.
func (s *Service) effectiveTimeout() time.Duration {
	cfg := s.readConfig()
	if cfg.TimeoutSec > 0 {
		return time.Duration(cfg.TimeoutSec) * time.Second
	}
	return DefaultProbeTimeout
}

// multiLayerErrorType maps the failing layer + low-level error onto
// the legacy last_error_type values for backwards compatibility.
func multiLayerErrorType(r MultiLayerResult) string {
	switch r.FirstFailedLayer {
	case LayerPing:
		if r.PingErr != nil && r.PingErr.Error() == "icmp_timeout" {
			return "icmp_timeout"
		}
		return "icmp_unreachable"
	case LayerSSH:
		if r.SSHErr != nil {
			pr := ProbeResult{Error: r.SSHErr}
			return pr.LastErrorType()
		}
		return "ssh_error"
	case LayerPrivilege:
		return "privilege_denied"
	}
	return ""
}

// bandIntervalForMonitoringState returns the per-host probe cadence
// for the given band, reading from the live ConnectivityConfig. Same
// table the v1.2.x code uses but indexed by the multi-layer band.
func bandIntervalForMonitoringState(band MonitoringState, cfg systemconfig.ConnectivityConfig) time.Duration {
	switch band {
	case StateOnline, StateUnknown:
		return time.Duration(cfg.OnlineSec) * time.Second
	case StateDegraded:
		return time.Duration(cfg.DegradedSec) * time.Second
	case StateCritical:
		return time.Duration(cfg.CriticalSec) * time.Second
	case StateDown:
		return time.Duration(cfg.DownSec) * time.Second
	case StateMaintenance:
		return time.Duration(cfg.MaintenanceSec) * time.Second
	}
	return time.Duration(cfg.OnlineSec) * time.Second
}
