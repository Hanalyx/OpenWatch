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
func TestCollectorInterfaceStatsAvailability(t *testing.T) {
	t.Run("system-os-intelligence/AC-24", func(t *testing.T) {
		const good = "lo||||100|200\nveth0|-1|||300|400\neth0|1000|full|virtio_net|1234|5678\n"
		var exitCode atomic.Int32
		var output atomic.Value
		output.Store(good)
		f := newReadFixture(t, 127, "1001\n", "ops", func(cmd string) (string, int) {
			if strings.Contains(cmd, "/usr/sbin/ip") && strings.Contains(cmd, "addr") {
				return `[{"ifname":"lo","mtu":65536,"link_type":"loopback"},{"ifname":"veth0","mtu":1500,"link_type":"ether"},{"ifname":"eth0","mtu":1500,"link_type":"ether"}]`, 0
			}
			if strings.Contains(cmd, "/sys/class/net/") {
				return output.Load().(string), int(exitCode.Load())
			}
			return "", 127
		})
		ctx := context.Background()
		if _, e := f.pool.Exec(ctx, `UPDATE credentials SET is_default=true WHERE id=$1`, f.credential); e != nil {
			t.Fatal(e)
		}
		svc := collector.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service)
		cycle := func() (collector.Snapshot, credprotect.ObservationState, map[string]map[string]any) {
			t.Helper()
			if _, e := svc.RunCycle(ctx, f.host); e != nil {
				t.Fatal(e)
			}
			for len(f.commands) > 0 {
				<-f.commands
			}
			var raw, meta, fresh []byte
			if e := f.pool.QueryRow(ctx, `SELECT snapshot,observation_state,category_freshness FROM host_intelligence_state WHERE host_id=$1`, f.host).Scan(&raw, &meta, &fresh); e != nil {
				t.Fatal(e)
			}
			var snap collector.Snapshot
			var state credprotect.ObservationState
			var freshness map[string]map[string]any
			for _, v := range []struct {
				raw []byte
				dst any
			}{{raw, &snap}, {meta, &state}, {fresh, &freshness}} {
				if e := json.Unmarshal(v.raw, v.dst); e != nil {
					t.Fatal(e)
				}
			}
			return snap, state, freshness
		}
		before, origin, fresh := cycle()
		want := map[string][2]uint64{"lo": {100, 200}, "veth0": {300, 400}, "eth0": {1234, 5678}}
		for _, nic := range before.NetworkInterfaces {
			if w, ok := want[nic.Name]; !ok || nic.RxBytes != w[0] || nic.TxBytes != w[1] {
				t.Errorf("valid stats lost: %+v", nic)
			}
			if nic.Name == "eth0" && (nic.Driver != "virtio_net" || nic.SpeedMbps != 1000) {
				t.Error("physical attributes lost", nic)
			}
			if nic.Name != "eth0" && (nic.Driver != "" || nic.SpeedMbps != 0) {
				t.Error("unavailable physical attributes became known", nic)
			}
		}
		if len(before.NetworkInterfaces) != 3 || origin.Fields["interface_stats"].Evaluation != credprotect.ObservationEvaluated || fresh["network_interfaces"]["status"] != "ok" {
			t.Error("complete mixed interface output was not observed", origin.Fields["interface_stats"], fresh)
		}
		for _, bad := range []struct{ name, raw string }{
			{"malformed-counter", strings.Replace(good, "1234", "garbage", 1)},
			{"missing-counter", strings.Replace(good, "1234|5678", "|5678", 1)},
			{"truncated-row", strings.Replace(good, "1234|5678", "1234", 1)},
			{"negative-counter", strings.Replace(good, "1234", "-1", 1)},
			{"counter-overflow", strings.Replace(good, "1234", "18446744073709551616", 1)},
			{"speed-overflow", strings.Replace(good, "1000|full", "18446744073709551616|full", 1)},
			{"failed-command", good},
			{"malformed-speed", strings.Replace(good, "1000|full", "fast|full", 1)},
			{"invalid-negative-speed", strings.Replace(good, "1000|full", "-2|full", 1)},
			{"missing-interface", strings.Replace(good, "eth0|1000|full|virtio_net|1234|5678\n", "", 1)},
			{"duplicate-interface", good + "eth0|1000|full|virtio_net|9|10\n"},
		} {
			t.Run(bad.name, func(t *testing.T) {
				output.Store(bad.raw)
				exitCode.Store(0)
				if bad.name == "failed-command" {
					exitCode.Store(1)
				}
				snap, state, fresh := cycle()
				field := state.Fields["interface_stats"]
				old := origin.Fields["interface_stats"]
				if field.Evaluation != credprotect.ObservationNotEvaluated || field.ObservedAt == nil || old.ObservedAt == nil || !field.ObservedAt.Equal(*old.ObservedAt) || fresh["network_interfaces"]["status"] == "ok" {
					t.Error("malformed or incomplete stats became fresh", field, fresh)
				}
				for _, nic := range snap.NetworkInterfaces {
					w := want[nic.Name]
					if nic.RxBytes != w[0] || nic.TxBytes != w[1] {
						t.Error("malformed counters overwrote prior data", nic)
					}
				}
			})
		}
	})
}
