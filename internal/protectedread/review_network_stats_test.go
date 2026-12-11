package protectedread_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
)

func TestReviewCollectorLoopbackPreservesValidNICStats(t *testing.T) {
	f := newReadFixture(t, 127, "1001\n", "ops", func(command string) (string, int) {
		if strings.Contains(command, "/usr/sbin/ip") && strings.Contains(command, "addr") {
			return `[{"ifname":"lo","mtu":65536,"operstate":"UNKNOWN","link_type":"loopback","addr_info":[]},{"ifname":"eth0","mtu":1500,"operstate":"UP","link_type":"ether","addr_info":[]}]`, 0
		}
		if strings.Contains(command, "/sys/class/net/") {
			// Loopback has no physical link speed, duplex or hardware driver.
			return "lo||||100|200\neth0|1000|full|virtio_net|1234|5678\n", 0
		}
		return "", 127
	})
	ctx := context.Background()
	if _, err := f.pool.Exec(ctx, `UPDATE credentials SET is_default=true WHERE id=$1`, f.credential); err != nil {
		t.Fatal(err)
	}
	svc := collector.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service)
	if _, err := svc.RunCycle(ctx, f.host); err != nil {
		t.Fatal(err)
	}
	var raw, stateRaw []byte
	if err := f.pool.QueryRow(ctx, `SELECT snapshot,observation_state FROM host_intelligence_state WHERE host_id=$1`, f.host).Scan(&raw, &stateRaw); err != nil {
		t.Fatal(err)
	}
	var snap collector.Snapshot
	var state credprotect.ObservationState
	if err := json.Unmarshal(raw, &snap); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(stateRaw, &state); err != nil {
		t.Fatal(err)
	}
	for _, nic := range snap.NetworkInterfaces {
		if nic.Name == "eth0" {
			if nic.RxBytes != 1234 || nic.TxBytes != 5678 || nic.Driver != "virtio_net" {
				t.Fatalf("loopback's unavailable attributes discarded valid eth0 stats: %#v; field=%#v", nic, state.Fields["interface_stats"])
			}
			return
		}
	}
	t.Fatal("positive ip addr fixture did not produce eth0")
}
