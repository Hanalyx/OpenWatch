package discovery

import (
	"os"
	"strings"
	"testing"
)

// @spec system-host-discovery
// @ac AC-15
func TestDiscoveryPackageProtectedBoundaryDocumented(t *testing.T) {
	t.Run("system-host-discovery/AC-15", func(t *testing.T) {
		raw, err := os.ReadFile("doc.go")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(raw), "protectedread") || !strings.Contains(string(raw), "origin") {
			t.Fatal("protected boundary is undocumented")
		}
	})
}

// @spec system-host-discovery
// @ac AC-06
// @ac AC-05
func TestDiscoverOneProtectedConnectionAndPartialFirewall(t *testing.T) {
	t.Run("system-host-discovery/AC-06", func(t *testing.T) {
		t.Run("system-host-discovery/AC-05", func(t *testing.T) {
			f, svc, _ := discoveryFixture(t, nil, nil)
			ctx := testCtx(t)
			facts, err := svc.Discover(ctx, f.Host, claimLease(t, f.Pool, f.Host))
			if err != nil {
				t.Fatal(err)
			}
			if f.Authentications.Load() != 1 || f.Execs.Load() < 5 {
				t.Fatal("batch did not share one login")
			}
			if facts.OSName == "" || facts.KernelRelease == "" || facts.FirewallService != "" || f.StdinBytes.Load() != 0 {
				t.Fatal("partial firewall result or no-replay boundary", facts)
			}
		})
	})
}

// @spec system-host-discovery
// @ac AC-07
// @ac AC-11
// @ac AC-12
// @ac AC-14
func TestDiscoverAtomicProjectionAndNotifications(t *testing.T) {
	t.Run("system-host-discovery/AC-07", func(t *testing.T) {
		t.Run("system-host-discovery/AC-11", func(t *testing.T) {
			t.Run("system-host-discovery/AC-12", func(t *testing.T) {
				t.Run("system-host-discovery/AC-14", func(t *testing.T) {
					bus := newStubBus()
					audit := newAuditRecorder()
					f, svc, commands := discoveryFixture(t, audit.Emit, bus)
					ctx := testCtx(t)
					for _, version := range []string{"9.4", "9.5"} {
						commands.version = version
						if _, err := svc.Discover(ctx, f.Host, claimLease(t, f.Pool, f.Host)); err != nil {
							t.Fatal(err)
						}
						var mirror, fact string
						var count int
						if err := f.Pool.QueryRow(ctx, `SELECT h.os_version,s.os_version,(SELECT count(*) FROM host_system_info WHERE host_id=$1) FROM hosts h JOIN host_system_info s ON s.host_id=h.id WHERE h.id=$1`, f.Host).Scan(&mirror, &fact, &count); err != nil || mirror != fact || fact != version || count != 1 {
							t.Fatal("projection diverged", mirror, fact, count, err)
						}
					}
					if !bus.Saw("host.discovered") || audit.CountFor("host.discovery.completed") != 2 {
						t.Fatal("accepted observation notification missing")
					}
					if _, err := f.Pool.Exec(ctx, `CREATE FUNCTION deny_discovery_mirror() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture mirror failure'; END $$; CREATE TRIGGER deny_mirror BEFORE UPDATE ON hosts FOR EACH ROW EXECUTE FUNCTION deny_discovery_mirror()`); err != nil {
						t.Fatal(err)
					}
					commands.version = "10"
					lease := claimLease(t, f.Pool, f.Host)
					if _, err := svc.Discover(ctx, f.Host, lease); err == nil {
						t.Fatal("interrupted write succeeded")
					}
					var version, status string
					if err := f.Pool.QueryRow(ctx, `SELECT s.os_version,j.status FROM host_system_info s JOIN job_queue j ON j.id=$2 WHERE s.host_id=$1`, f.Host, lease.JobID).Scan(&version, &status); err != nil || version != "9.5" || status != "processing" {
						t.Fatal("failed transaction leaked facts or lease completion", version, status, err)
					}
					if audit.CountFor("host.discovery.completed") != 2 {
						t.Fatal("failed write emitted success")
					}
				})
			})
		})
	})
}
