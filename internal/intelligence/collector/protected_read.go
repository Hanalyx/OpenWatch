package collector

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/protectedread"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

// WithProtectedReads supplies trusted process composition, never a transport.
func (s *Service) WithProtectedReads(store *credprotect.Store, reads *protectedread.Service) *Service {
	s.observationStore = store
	s.reads = reads
	return s
}

// WithConnectivityLoader narrows action limits within the existing cycle budget.
func (s *Service) WithConnectivityLoader(load func(context.Context) (systemconfig.ConnectivityConfig, error)) *Service {
	s.connectivity = load
	return s
}

// RunCycle owns capture, transport join and final recording under one budget.
func (s *Service) RunCycle(ctx context.Context, host uuid.UUID) ([]Event, error) {
	budget, err := credprotect.NewReadBudget(ctx, 10*time.Minute)
	if err != nil {
		return nil, err
	}
	defer budget.Close()
	if s.observationStore == nil || s.reads == nil {
		return nil, credprotect.NewAttemptFailure(credprotect.FailureProtectionUnavailable, credprotect.ErrProcessUnavailable, nil)
	}
	cfg := systemconfig.DefaultConnectivity()
	if s.connectivity != nil {
		cfg, err = s.connectivity(budget.WorkContext())
		if err != nil {
			return nil, err
		}
	}
	if cfg.TimeoutSec < 1 || cfg.TimeoutSec > 30 {
		return nil, credprotect.ErrInvalid
	}
	origin, err := s.observationStore.CaptureObservation(budget.WorkContext(), credprotect.ObservationSelection{HostID: host, Consumer: credprotect.ObservationCollector})
	if err != nil {
		return nil, err
	}
	op, _, runErr := s.reads.Begin(budget.WorkContext(), protectedread.Request{Origin: origin, Consumer: protectedread.Collector, NetworkTimeout: time.Duration(cfg.TimeoutSec) * time.Second, Budget: budget})
	var updates map[string]credprotect.FieldObservation
	var passwordCommands int
	if runErr == nil {
		updates, passwordCommands, runErr = s.collectProtected(budget.WorkContext(), op)
		runErr = errors.Join(runErr, op.Close())
	} else {
		updates = map[string]credprotect.FieldObservation{}
		for _, key := range collectorObservationFields() {
			updates[key] = credprotect.FieldObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: protectedread.Reason(runErr)}
		}
	}
	budget.FinishWork()
	var events []Event
	err = budget.Record(func(record context.Context) error {
		var saveErr error
		events, saveErr = s.persistObservation(record, s.observationStore, origin, updates, op.Hints())
		if saveErr == nil && passwordCommands > 0 && s.emit != nil {
			provenance := origin.Provenance()
			correlationID, _ := correlation.From(ctx)
			s.emit(record, audit.SystemIntelligenceSudoPasswordUsed, audit.Event{
				ActorType: "system", ActorID: "intelligence-collector",
				CorrelationID: correlationID, ResourceType: "host", ResourceID: host.String(),
				Detail: audit.MakeDetail(map[string]any{"credential_id": provenance.CredentialID.String(), "host_id": host.String(), "command_count": passwordCommands}),
			})
		}
		return saveErr
	})
	if err != nil {
		if errors.Is(err, credprotect.ErrAccountSnapshotChanged) {
			return nil, errors.Join(runErr, credprotect.NewAttemptFailure(credprotect.FailureAccountChanged, err, nil))
		}
		return nil, errors.Join(runErr, credprotect.NewAttemptFailure(credprotect.FailureNotRecorded, errors.Join(owssh.ErrNotRecorded, err), nil))
	}
	correlationID, _ := correlation.From(ctx)
	for _, event := range events {
		s.publishEvent(ctx, host, event)
		s.emitAuditFor(ctx, host, event, correlationID)
	}
	return events, runErr
}
func collectorObservationFields() []string {
	return []string{"users.passwd", "users.shadow", "groups", "ports", "interfaces", "interface_stats", "routes", "firewall", "packages", "services", "kernel_release", "uptime", "mountpoints", "reboot", "config:/etc/passwd", "config:/etc/shadow", "config:/etc/sudoers", "config:/etc/ssh/sshd_config"}
}
func (s *Service) collectProtected(ctx context.Context, op *protectedread.Operation) (map[string]credprotect.FieldObservation, int, error) {
	var readErr error
	passwordCommands := map[protectedread.CommandID]bool{}
	updates := map[string]credprotect.FieldObservation{}
	for _, key := range collectorObservationFields() {
		updates[key] = credprotect.FieldObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: "failed"}
	}
	read := func(id protectedread.CommandID, key string) ([]byte, int, *time.Time, bool) {
		observed, err := op.Read(ctx, id)
		if observed.Sudo != nil && observed.Sudo.Command.PasswordSent {
			passwordCommands[id] = true
		}
		if err != nil && !errors.Is(err, owssh.ErrExecutionNotEstablished) {
			readErr = errors.Join(readErr, err)
		}
		if err != nil || observed.Evaluation != credprotect.ObservationEvaluated || observed.ObservedAt == nil {
			reason := observed.Reason
			if reason == "" {
				reason = "execution_not_established"
			}
			updates[key] = credprotect.FieldObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: reason}
			return nil, 0, nil, false
		}
		accept := func(out []byte, code int) ([]byte, int, *time.Time, bool) {
			if code == 0 && !validProtectedOutput(key, out) {
				updates[key] = credprotect.FieldObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: "failed"}
				return nil, 0, nil, false
			}
			return out, code, observed.ObservedAt, true
		}
		if observed.Plain != nil && observed.Plain.ExitStatus != nil {
			return accept(observed.Plain.Stdout, *observed.Plain.ExitStatus)
		}
		if observed.Sudo != nil && observed.Sudo.Command.ExitStatus != nil {
			return accept(observed.Sudo.Command.Stdout, *observed.Sudo.Command.ExitStatus)
		}
		return nil, 0, nil, false
	}
	value := func(key string, v any, at *time.Time) {
		if at == nil {
			return
		}
		raw, err := json.Marshal(v)
		if err != nil {
			return
		}
		updates[key] = credprotect.FieldObservation{Evaluation: credprotect.ObservationEvaluated, Value: raw, ObservedAt: *at}
	}
	passwd, code, at, ok := read(protectedread.Passwd, "users.passwd")
	if ok && code == 0 {
		if parsed, err := ParsePasswdShadow(passwd, nil); err == nil && (len(parsed.Users) > 0 || len(strings.TrimSpace(string(passwd))) == 0) {
			value("users.passwd", parsed.Users, at)
			if shadow, code, at, ok := read(protectedread.Shadow, "users.shadow"); ok && code == 0 {
				if combined, err := ParsePasswdShadow(passwd, shadow); err == nil && completeShadowCoverage(passwd, shadow) {
					value("users.shadow", combined.Users, at)
				}
			}
		}
	}
	if out, code, at, ok := read(protectedread.Groups, "groups"); ok && code == 0 {
		value("groups", parseGroupOutput(out), at)
	}
	if out, code, at, ok := read(protectedread.Ports, "ports"); ok && code == 0 {
		if ports, err := ParseListeningPorts(out); err == nil {
			value("ports", ports, at)
		}
	}
	var observedInterfaces []NetworkInterface
	if out, code, at, ok := read(protectedread.Interfaces, "interfaces"); ok && code == 0 {
		if interfaces, err := ParseIPAddrJSON(out); err == nil {
			observedInterfaces = interfaces
			value("interfaces", interfaces, at)
		}
	}
	if out, code, at, ok := read(protectedread.InterfaceStats, "interface_stats"); ok && code == 0 {
		if completeInterfaceStats(out, observedInterfaces) {
			value("interface_stats", ParseSysfsNetStats(out), at)
		} else {
			updates["interface_stats"] = credprotect.FieldObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: "partial"}
		}
	}
	if out, code, at, ok := read(protectedread.Routes, "routes"); ok && code == 0 {
		if routes, err := ParseIPRouteJSON(out); err == nil {
			value("routes", routes, at)
		}
	}
	if engine, code, _, ok := read(protectedread.FirewallEngine, "firewall"); ok && code == 0 {
		name := strings.TrimSpace(string(engine))
		var command protectedread.CommandID
		switch name {
		case "ufw":
			command = protectedread.UFWRules
		case "nft":
			command = protectedread.NFTRules
		case "iptables":
			command = protectedread.IPTablesRules
		}
		if command != 0 {
			if out, code, at, ok := read(command, "firewall"); ok && code == 0 {
				value("firewall", countProtectedRules(name, out), at)
			}
		} else {
			updates["firewall"] = credprotect.FieldObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: "unsupported_engine"}
		}
	}
	if out, code, at, ok := read(protectedread.Packages, "packages"); ok && code == 0 {
		if packages, err := ParseInstalledPackages(out); err == nil {
			value("packages", packages, at)
		}
	}
	if out, code, at, ok := read(protectedread.Services, "services"); ok && code == 0 {
		value("services", parseSystemctlUnits(out), at)
	}
	if out, code, at, ok := read(protectedread.Kernel, "kernel_release"); ok && code == 0 && strings.TrimSpace(string(out)) != "" {
		value("kernel_release", strings.TrimSpace(string(out)), at)
	}
	if out, code, at, ok := read(protectedread.Uptime, "uptime"); ok && code == 0 {
		fields := strings.Fields(string(out))
		if len(fields) > 0 {
			if n, err := strconv.ParseFloat(fields[0], 64); err == nil && n >= 0 {
				value("uptime", int64(n), at)
			}
		}
	}
	if out, code, at, ok := read(protectedread.Mounts, "mountpoints"); ok && code == 0 {
		value("mountpoints", parseProcMounts(out), at)
	}
	if _, code, at, ok := read(protectedread.Reboot, "reboot"); ok && (code == 0 || code == 1) {
		value("reboot", code == 0, at)
	}
	for _, file := range []struct {
		path    string
		command protectedread.CommandID
	}{{"/etc/passwd", protectedread.HashPasswd}, {"/etc/shadow", protectedread.HashShadow}, {"/etc/sudoers", protectedread.HashSudoers}, {"/etc/ssh/sshd_config", protectedread.HashSSHD}} {
		key := "config:" + file.path
		if out, code, at, ok := read(file.command, key); ok && code == 0 {
			fields := strings.Fields(string(out))
			if len(fields) > 0 && len(fields[0]) == 64 {
				if _, err := hex.DecodeString(fields[0]); err == nil {
					value(key, strings.ToLower(fields[0]), at)
				}
			}
		}
	}
	return updates, len(passwordCommands), readErr
}

// completeInterfaceStats accepts unavailable physical attributes as unknown,
// but requires valid counters and complete rows for each observed interface.
func completeInterfaceStats(raw []byte, interfaces []NetworkInterface) bool {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return false
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Split(line, "|")
		if len(fields) != 6 || fields[0] == "" || seen[fields[0]] {
			return false
		}
		seen[fields[0]] = true
		if fields[1] != "" {
			speed, err := strconv.ParseInt(fields[1], 10, strconv.IntSize)
			if err != nil || speed < -1 {
				return false
			}
		}
		switch fields[2] {
		case "", "unknown", "full", "half":
		default:
			return false
		}
		for _, index := range []int{4, 5} {
			if _, err := strconv.ParseUint(fields[index], 10, 64); err != nil {
				return false
			}
		}
	}
	for _, iface := range interfaces {
		if !seen[iface.Name] {
			return false
		}
	}
	return true
}
func countProtectedRules(engine string, raw []byte) int {
	n := 0
	for _, line := range strings.Split(string(raw), "\n") {
		text := strings.TrimSpace(line)
		switch engine {
		case "ufw":
			if strings.HasPrefix(text, "[") {
				n++
			}
		case "iptables":
			if strings.HasPrefix(text, "-A ") {
				n++
			}
		case "nft":
			if strings.Contains(text, " accept") || strings.Contains(text, " drop") || strings.Contains(text, " reject") {
				if !strings.HasPrefix(text, "type ") && !strings.HasPrefix(text, "policy ") {
					n++
				}
			}
		}
	}
	return n
}
