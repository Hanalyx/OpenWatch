package collector

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

type collectorCommands struct {
	version    string
	denyShadow bool
}

func (c *collectorCommands) serve(s gossh.Session) {
	command := s.RawCommand()
	out := ""
	code := 0
	switch {
	case strings.Contains(command, "/usr/bin/id"):
		out = "1001\n"
	case strings.Contains(command, "sha256sum"):
		if c.denyShadow && strings.Contains(command, "/etc/shadow") {
			code = 1
		} else {
			path := "/etc/passwd"
			for _, candidate := range []string{"/etc/shadow", "/etc/sudoers", "/etc/ssh/sshd_config"} {
				if strings.Contains(command, candidate) {
					path = candidate
				}
			}
			out = strings.Repeat("a", 64) + "  " + path + "\n"
		}
	case strings.Contains(command, "/etc/passwd"):
		out = "root:x:0:0:root:/root:/bin/bash\nops:x:1001:1001:Operator:/home/ops:/bin/bash\n"
	case strings.Contains(command, "/etc/shadow"):
		if c.denyShadow {
			code = 1
		} else {
			out = "root:!:20000:0:30:7:::\nops:!:20000:0:30:7:::\n"
		}
	case strings.Contains(command, "getent"):
		out = "wheel:x:10:root,ops\n"
	case strings.Contains(command, "/usr/bin/ss"):
		out = "State Recv-Q Send-Q Local Address:Port Peer Address:Port\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
	case strings.Contains(command, "rpm"):
		out = "sudo " + c.version + "\nopenssh 9.0\n"
	case strings.Contains(command, "list-units"):
		out = "sshd.service loaded active running OpenSSH\n"
	case strings.Contains(command, "uname"):
		out = "5.14.0\n"
	case strings.Contains(command, "reboot-required"):
		code = 1
	case strings.Contains(command, "/proc/uptime"):
		out = "100.0 50.0\n"
	case strings.Contains(command, "/proc/mounts"):
		out = "/dev/sda1 / ext4 rw 0 0\n"
	default:
		code = 127
	}
	_, _ = io.WriteString(s, out)
	_ = s.Exit(code)
}
func collectorFixture(t *testing.T, emit AuditEmitFunc, bus Publisher) (*readfixture.Fixture, *Service, *collectorCommands) {
	t.Helper()
	commands := &collectorCommands{version: "1"}
	f := readfixture.New(t, commands.serve)
	return f, NewService(f.Pool, emit, bus).WithProtectedReads(f.Process.Observations(), f.Reads), commands
}

// persist is a test-only delegating bridge. It captures real origins and calls
// the production writer; it does not contain an alternate SQL implementation.
func (s *Service) persist(ctx context.Context, h uuid.UUID, snap Snapshot, _ []Event) error {
	store := credprotect.New(s.pool)
	origin, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: h, Consumer: credprotect.ObservationCollector})
	if err != nil {
		return err
	}
	values := simpleFields(&snap)
	values["users.passwd"] = snap.Users
	values["users.shadow"] = snap.Users
	for path, v := range snap.ConfigHashes {
		values["config:"+path] = v
	}
	updates := map[string]credprotect.FieldObservation{}
	for key, value := range values {
		category := key
		switch key {
		case "users.passwd", "users.shadow":
			category = "users"
		case "ports":
			category = "listening_ports"
		case "interfaces", "interface_stats":
			category = "network_interfaces"
		case "firewall":
			category = "firewall_rule_count"
		}
		if strings.HasPrefix(key, "config:") {
			category = "config_hashes"
		}
		if snap.Observed[SnapCategory(category)] {
			raw, e := json.Marshal(value)
			if e != nil {
				return e
			}
			updates[key] = credprotect.FieldObservation{Evaluation: credprotect.ObservationEvaluated, Value: raw, ObservedAt: snap.CollectedAt}
		} else if reason := snap.Attempts[SnapCategory(category)]; reason != "" {
			updates[key] = credprotect.FieldObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: reason}
		}
	}
	_, err = s.persistObservation(ctx, store, origin, updates)
	return err
}
