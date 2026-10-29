package discovery

import (
	"context"
	"io"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	"github.com/Hanalyx/openwatch/internal/queue"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

type discoveryCommands struct {
	version   string
	onCommand func()
	firewall  bool
}

func (c *discoveryCommands) serve(s gossh.Session) {
	if c.onCommand != nil {
		c.onCommand()
	}
	command := s.RawCommand()
	out := ""
	code := 0
	switch {
	case strings.Contains(command, "/usr/bin/id"):
		out = "1001\n"
	case strings.Contains(command, "/etc/os-release"):
		out = strings.ReplaceAll(rhel9OSRelease, "9.4", c.version)
	case strings.Contains(command, "uname"):
		out = "Linux 5.14.0-362.el9.x86_64 #1 SMP Wed Aug 23 19:16:43 UTC 2025 x86_64\n"
	case strings.Contains(command, "/proc/meminfo"):
		out = "MemTotal: 8011028 kB\nMemAvailable: 3567812 kB\nSwapTotal: 4194300 kB\n"
	case strings.Contains(command, "/usr/bin/df"):
		out = "Filesystem 1G-blocks Used Available Use% Mounted on\n/dev/sda1 50G 12G 38G 25% /\n"
	case strings.Contains(command, "hostname"):
		out = "rhel9-host.example.com\n"
	case strings.Contains(command, "getenforce"):
		out = "Enforcing\n"
	case strings.Contains(command, "aa-status"):
		code = 1
	case strings.Contains(command, "ufw") && c.firewall:
		out = "active\n"
	default:
		code = 127
	}
	_, _ = io.WriteString(s, out)
	_ = s.Exit(code)
}
func discoveryFixture(t *testing.T, emit AuditEmitFunc, bus Publisher) (*readfixture.Fixture, *Service, *discoveryCommands) {
	t.Helper()
	commands := &discoveryCommands{version: "9.4"}
	f := readfixture.New(t, commands.serve)
	return f, NewService(f.Pool, emit, bus).WithProtectedReads(f.Process.Observations(), f.Reads), commands
}

// persist is a test-only delegating bridge to the origin/lease writer.
func (s *Service) persist(ctx context.Context, h uuid.UUID, lease queue.Lease, facts SystemFacts, obs *observations) error {
	if facts.Attempts == nil {
		facts.Attempts = map[FactCategory]string{}
	}
	for _, category := range allFactCategories {
		if !facts.Observed[category] && facts.Attempts[category] == "" {
			facts.Attempts[category] = "failed"
		}
	}
	store := credprotect.New(s.pool)
	origin, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: h, Consumer: credprotect.ObservationDiscovery})
	if err != nil {
		return err
	}
	_, err = s.persistObservation(ctx, store, origin, lease, facts, obs)
	return err
}
