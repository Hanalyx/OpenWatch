package discovery

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/intelligence/probe"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	"github.com/Hanalyx/openwatch/internal/queue"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

// WithProtectedReads supplies the same observation authority as the reader.
// No missing dependency falls back to a raw credential or transport.
func (s *Service) WithProtectedReads(store *credprotect.Store, reads *protectedread.Service) *Service {
	s.observationStore = store
	s.reads = reads
	return s
}

// WithConnectivityLoader loads action caps inside the already running budget.
func (s *Service) WithConnectivityLoader(load func(context.Context) (systemconfig.ConnectivityConfig, error)) *Service {
	s.connectivity = load
	return s
}

// WithDiscoveryConfigLoader supplies the normal cadence within the operation budget.
func (s *Service) WithDiscoveryConfigLoader(load func(context.Context) (systemconfig.DiscoveryConfig, error)) *Service {
	s.discoveryConfig = load
	return s
}

type discoverySchedule struct {
	NextAt       time.Time `json:"next_at"`
	networkError error
}

// Discover owns one origin and deadline from before network work through save.
func (s *Service) Discover(ctx context.Context, hostID uuid.UUID, lease queue.Lease) (SystemFacts, error) {
	var facts SystemFacts
	if !lease.Valid() {
		return facts, ErrNoLease
	}
	timeout := s.runTimeout
	if timeout <= 0 || timeout > RunTimeout {
		timeout = RunTimeout
	}
	budget, err := credprotect.NewReadBudget(ctx, timeout)
	if err != nil {
		return facts, err
	}
	defer budget.Close()
	// A local refusal has no remote origin to save. Finish only its existing
	// queue lease, charging the same final recording ledger and no network backoff.
	refuseBeforeCapture := func(cause error) (SystemFacts, error) {
		budget.FinishWork()
		recordErr := budget.Record(func(record context.Context) error {
			return queue.FailLeased(record, s.pool, lease, "host.discovery: local refusal before observation capture")
		})
		if recordErr != nil {
			return facts, errors.Join(cause, credprotect.NewAttemptFailure(credprotect.FailureNotRecorded, errors.Join(owssh.ErrNotRecorded, recordErr), nil))
		}
		return facts, cause
	}
	if s.observationStore == nil || s.reads == nil {
		return refuseBeforeCapture(credprotect.NewAttemptFailure(credprotect.FailureProtectionUnavailable, credprotect.ErrProcessUnavailable, nil))
	}
	config := systemconfig.DefaultConnectivity()
	if s.connectivity != nil {
		config, err = s.connectivity(budget.WorkContext())
		if err != nil {
			return refuseBeforeCapture(err)
		}
	}
	if config.TimeoutSec < 1 || config.TimeoutSec > 30 {
		return refuseBeforeCapture(credprotect.ErrInvalid)
	}
	cadence := systemconfig.DefaultDiscovery()
	if s.discoveryConfig != nil {
		cadence, err = s.discoveryConfig(budget.WorkContext())
		if err != nil {
			return refuseBeforeCapture(err)
		}
	}
	if err = cadence.Validate(); err != nil {
		return refuseBeforeCapture(err)
	}
	origin, err := s.observationStore.CaptureObservation(budget.WorkContext(), credprotect.ObservationSelection{HostID: hostID, Consumer: credprotect.ObservationDiscovery})
	if err != nil {
		return refuseBeforeCapture(err)
	}
	operation, _, runErr := s.reads.Begin(budget.WorkContext(), protectedread.Request{Origin: origin, Consumer: protectedread.Discovery, NetworkTimeout: time.Duration(config.TimeoutSec) * time.Second, Budget: budget})
	runErr = discoveryReadFailure(ctx, runErr)
	var hints *observations
	if runErr == nil {
		facts, runErr = s.collectProtected(budget.WorkContext(), ctx, operation)
		h := operation.Hints()
		hints = &observations{sshAuth: h.SSHAuthMethod, sudo: h.SudoMode}
		runErr = errors.Join(runErr, operation.Close())
	} else {
		facts = SystemFacts{CollectedAt: time.Now(), Attempts: map[FactCategory]string{}}
		for _, category := range allFactCategories {
			facts.Attempts[category] = protectedread.Reason(runErr)
		}
	}
	facts.schedule = &discoverySchedule{NextAt: time.Now().Add(time.Duration(cadence.IntervalSec) * time.Second)}
	// Action/work deadlines after network entry are failures of this host run.
	// Outer caller cancellation and prelaunch deferral do not charge backoff.
	transportFailed := owssh.TransportFailure(runErr)
	if runErr != nil && ctx.Err() == nil && (transportFailed || !credprotect.ProtectionDeferred(runErr) && !errors.Is(runErr, context.Canceled) && !errors.Is(runErr, context.DeadlineExceeded)) {
		runErr = discoveryReadFailure(ctx, runErr)
		facts.schedule.networkError = runErr
	}
	budget.FinishWork()
	var applied bool
	err = budget.Record(func(record context.Context) error {
		var saveErr error
		applied, saveErr = s.persistObservation(record, s.observationStore, origin, lease, facts, hints)
		return saveErr
	})
	if err != nil {
		if errors.Is(err, credprotect.ErrAccountSnapshotChanged) {
			return facts, errors.Join(runErr, credprotect.NewAttemptFailure(credprotect.FailureAccountChanged, err, nil))
		}
		return facts, errors.Join(runErr, credprotect.NewAttemptFailure(credprotect.FailureNotRecorded, errors.Join(owssh.ErrNotRecorded, err), nil))
	}
	if runErr != nil {
		return facts, runErr
	}
	if !applied {
		for _, observed := range facts.Observed {
			if observed {
				return facts, nil
			} // A newer saved attempt superseded this result.
		}
		return facts, credprotect.NewAttemptFailure(credprotect.FailureExecutionNotEstablished, owssh.ErrExecutionNotEstablished, nil)
	}
	s.publishBusEvent(hostID, facts)
	s.emitAuditSuccess(ctx, hostID, facts)
	return facts, nil
}

// discoveryReadFailure preserves outer cancellation while attributing an
// interrupted exchange to transport, including an internal action deadline.
func discoveryReadFailure(caller context.Context, err error) error {
	if caller.Err() == nil && owssh.TransportFailure(err) {
		return credprotect.NewAttemptFailure(credprotect.FailureTransport, err, nil)
	}
	return err
}

func (s *Service) collectProtected(ctx, caller context.Context, operation *protectedread.Operation) (SystemFacts, error) {
	var readErr error
	facts := SystemFacts{Observed: map[FactCategory]bool{}, Attempts: map[FactCategory]string{}, ObservationTimes: map[FactCategory]time.Time{}}
	read := func(id protectedread.CommandID, category FactCategory) ([]byte, int, bool) {
		// Keep the interrupted exchange as the cause. A closed client's later
		// local refusals cannot replace it or trigger another command.
		if owssh.TransportFailure(readErr) {
			facts.Attempts[category] = protectedread.Reason(readErr)
			return nil, 0, false
		}
		observed, err := operation.Read(ctx, id)
		err = discoveryReadFailure(caller, err)
		if err != nil {
			observed.Reason = protectedread.Reason(err)
		}
		if err != nil && (!errors.Is(err, owssh.ErrExecutionNotEstablished) || owssh.TransportFailure(err)) {
			readErr = errors.Join(readErr, err)
		}
		if err != nil || observed.Evaluation != credprotect.ObservationEvaluated || observed.ObservedAt == nil {
			reason := observed.Reason
			if reason == "" {
				reason = "execution_not_established"
			}
			facts.Attempts[category] = reason
			return nil, 0, false
		}
		facts.ObservationTimes[category] = *observed.ObservedAt
		if observed.Plain != nil && observed.Plain.ExitStatus != nil {
			return observed.Plain.Stdout, *observed.Plain.ExitStatus, true
		}
		if observed.Sudo != nil && observed.Sudo.Command.ExitStatus != nil {
			return observed.Sudo.Command.Stdout, *observed.Sudo.Command.ExitStatus, true
		}
		facts.Attempts[category] = "execution_not_established"
		return nil, 0, false
	}
	mark := func(category FactCategory) { facts.Observed[category] = true; delete(facts.Attempts, category) }
	if out, code, ok := read(protectedread.OSRelease, CatOSRelease); ok && code == 0 {
		if f, err := probe.ParseOSRelease(out); err == nil && f.OSID != "" {
			facts.OSName, facts.OSVersion, facts.OSVersionFull = f.OSName, f.OSVersion, f.OSVersionFull
			facts.OSID, facts.OSIDLike, facts.OSPrettyName = f.OSID, f.OSIDLike, f.OSPrettyName
			facts.PlatformIdentifier, facts.OSFamily = f.PlatformIdentifier, deriveOSFamily(f.OSID, f.OSIDLike)
			mark(CatOSRelease)
		}
	}
	if out, code, ok := read(protectedread.Uname, CatUname); ok && code == 0 {
		if f, err := probe.ParseUname(out); err == nil && f.KernelRelease != "" {
			facts.KernelName, facts.KernelRelease, facts.KernelVersion, facts.Architecture = f.KernelName, f.KernelRelease, f.KernelVersion, f.Architecture
			mark(CatUname)
		}
	}
	if out, code, ok := read(protectedread.Memory, CatMemory); ok && code == 0 {
		if f, err := probe.ParseMemInfo(out); err == nil && f.MemTotalMB > 0 {
			facts.MemTotalMB, facts.MemAvailableMB, facts.SwapTotalMB = f.MemTotalMB, f.MemAvailableMB, f.SwapTotalMB
			mark(CatMemory)
		}
	}
	if out, code, ok := read(protectedread.Disk, CatDisk); ok && code == 0 {
		total, used, free := parseDfRoot(out)
		if total > 0 {
			facts.DiskTotalGB, facts.DiskUsedGB, facts.DiskFreeGB = total, used, free
			mark(CatDisk)
		}
	}
	if out, code, ok := read(protectedread.Hostname, CatHostname); ok && code == 0 && strings.TrimSpace(string(out)) != "" {
		facts.Hostname = strings.TrimSpace(string(out))
		mark(CatHostname)
	}
	if out, code, ok := read(protectedread.FQDN, CatFQDN); ok && code == 0 && strings.TrimSpace(string(out)) != "" {
		facts.FQDN = strings.TrimSpace(string(out))
		mark(CatFQDN)
	}
	if out, code, ok := read(protectedread.SELinux, CatSELinux); ok && code == 0 {
		switch text := strings.ToLower(strings.TrimSpace(string(out))); text {
		case "enforcing", "permissive", "disabled":
			facts.SELinuxStatus = text
			mark(CatSELinux)
		}
	}
	if _, code, ok := read(protectedread.AppArmor, CatAppArmor); ok && (code == 0 || code == 1) {
		facts.AppArmorEnabled = code == 0
		mark(CatAppArmor)
	}
	for _, candidate := range []struct {
		id      protectedread.CommandID
		service string
	}{{protectedread.FirewalldService, "firewalld"}, {protectedread.UFWStatus, "ufw"}, {protectedread.NFTRules, "nftables"}, {protectedread.IPTablesList, "iptables"}, {protectedread.FirewalldState, "firewalld"}} {
		out, code, ok := read(candidate.id, CatFirewall)
		if !ok || code != 0 {
			continue
		}
		status := strings.TrimSpace(string(out))
		switch candidate.id {
		case protectedread.UFWStatus:
			status = firstWord(status)
		case protectedread.NFTRules, protectedread.IPTablesList:
			status = "active"
		}
		if status != "active" && status != "inactive" && status != "running" && status != "not running" {
			continue
		}
		facts.FirewallService, facts.FirewallStatus = candidate.service, status
		mark(CatFirewall)
		break
	}
	for _, category := range allFactCategories {
		if !facts.Observed[category] && facts.Attempts[category] == "" {
			facts.Attempts[category] = "failed"
		}
	}
	facts.CollectedAt = time.Now().UTC()
	return facts, readErr
}
