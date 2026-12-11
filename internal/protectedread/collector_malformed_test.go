package protectedread_test

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
)

// @spec system-os-intelligence
// @ac AC-24
func TestActualCollectorMalformedReadsPreserveFacts(t *testing.T) {
	t.Run("system-os-intelligence/AC-24", func(t *testing.T) {
		var phase atomic.Int32
		f := newReadFixture(t, 127, "1001\n", "ops", func(command string) (string, int) {
			p := phase.Load()
			if strings.Contains(command, "sha256sum") {
				path := "/etc/passwd"
				for _, candidate := range []string{"/etc/shadow", "/etc/sudoers", "/etc/ssh/sshd_config"} {
					if strings.Contains(command, candidate) {
						path = candidate
					}
				}
				if p > 0 {
					path = "/wrong/target"
				}
				return strings.Repeat("a", 64) + "  " + path + "\n", 0
			}
			if strings.Contains(command, "/etc/passwd") {
				return "ops:x:1001:1001:Operator:/home/ops:/bin/bash\n", 0
			}
			if strings.Contains(command, "/etc/shadow") {
				if p > 0 {
					return "other:!:20000:0:30:7:::\n", 0
				}
				return "ops:!:20000:0:30:7:::\n", 0
			}
			if strings.Contains(command, "/proc/uptime") {
				if p > 0 {
					return "Inf 0\n", 0
				}
				return "1000.0 20.0\n", 0
			}
			out := ""
			switch {
			case strings.Contains(command, "/usr/bin/getent"):
				out = "wheel:x:10:ops\n"
			case strings.Contains(command, "rpm -qa"):
				out = "sudo 1\n"
			case strings.Contains(command, "/usr/bin/systemctl"):
				out = "sshd.service loaded active running SSH\n"
			case strings.Contains(command, "/usr/bin/ss'"):
				out = "State Recv-Q Send-Q Local Peer\nLISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n"
			case strings.Contains(command, "/proc/mounts"):
				out = "/dev/sda1 / ext4 rw 0 0\n"
			default:
				return "", 127
			}
			if p == 1 {
				return "malformed\n", 0
			}
			if p == 2 {
				return "", 0
			}
			return out, 0
		})
		ctx := context.Background()
		if _, err := f.pool.Exec(ctx, `UPDATE credentials SET is_default=true WHERE id=$1`, f.credential); err != nil {
			t.Fatal(err)
		}
		svc := collector.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service)
		read := func() (collector.Snapshot, credprotect.ObservationState) {
			var raw, metadata []byte
			if err := f.pool.QueryRow(ctx, `SELECT snapshot,observation_state FROM host_intelligence_state WHERE host_id=$1`, f.host).Scan(&raw, &metadata); err != nil {
				t.Fatal(err)
			}
			var snap collector.Snapshot
			var state credprotect.ObservationState
			if err := json.Unmarshal(raw, &snap); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(metadata, &state); err != nil {
				t.Fatal(err)
			}
			return snap, state
		}
		if _, err := svc.RunCycle(ctx, f.host); err != nil {
			t.Fatal(err)
		}
		before, prior := read()
		if !before.Users["ops"].Locked || len(before.Groups) != 1 || len(before.Packages) != 1 || len(before.Services) != 1 || len(before.ListeningPorts) != 1 || len(before.Mountpoints) != 1 {
			t.Fatal("positive parser fixture incomplete")
		}
		phase.Store(1)
		events, err := svc.RunCycle(ctx, f.host)
		if err != nil {
			t.Fatal(err)
		}
		after, state := read()
		for _, key := range []string{"users.shadow", "groups", "packages", "services", "ports", "mountpoints", "uptime", "config:/etc/passwd", "config:/etc/shadow", "config:/etc/sudoers", "config:/etc/ssh/sshd_config"} {
			now, old := state.Fields[key], prior.Fields[key]
			if now.Evaluation != credprotect.ObservationNotEvaluated || now.ObservedAt == nil || old.ObservedAt == nil || !now.ObservedAt.Equal(*old.ObservedAt) {
				t.Errorf("malformed %s became fresh", key)
			}
		}
		if !after.Users["ops"].Locked || len(after.Groups) != 1 || len(after.Packages) != 1 || len(after.Services) != 1 || len(after.ListeningPorts) != 1 || len(after.Mountpoints) != 1 || after.UptimeSeconds != before.UptimeSeconds || len(events) != 0 {
			t.Fatal("malformed reads changed facts or emitted events")
		}
		phase.Store(2)
		if _, err = svc.RunCycle(ctx, f.host); err != nil {
			t.Fatal(err)
		}
		empty, state := read()
		if len(empty.Groups) != 0 || len(empty.Packages) != 0 || len(empty.Services) != 0 || len(empty.ListeningPorts) != 0 || len(empty.Mountpoints) != 0 {
			t.Fatal("valid empty observations did not replace prior values")
		}
		for _, key := range []string{"groups", "packages", "services", "ports", "mountpoints"} {
			if state.Fields[key].Evaluation != credprotect.ObservationEvaluated {
				t.Fatal("valid empty refused", key)
			}
		}
	})
}
