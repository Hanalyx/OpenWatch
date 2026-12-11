package protectedread_test

import (
	"context"
	"strings"
	"testing"
	"time"

	pr "github.com/Hanalyx/openwatch/internal/protectedread"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/intelligence/discovery"
)

// @spec system-host-discovery
// @ac AC-34
// @ac AC-35
func TestActualDiscoveryProtectedOrigin(t *testing.T) {
	t.Run("system-host-discovery/AC-34", func(t *testing.T) {
		t.Run("system-host-discovery/AC-35", func(t *testing.T) {
			for _, edited := range []bool{false, true} {
				t.Run(map[bool]string{false: "control", true: "account_edit_after_read"}[edited], func(t *testing.T) {
					var afterOS func()
					f := newReadFixture(t, 1, "1001\n", "ops", func(command string) (string, int) {
						if strings.Contains(command, "/etc/os-release") {
							if afterOS != nil {
								afterOS()
							}
							return "NAME=Fixture\nID=rocky\nVERSION_ID=9\n", 0
						}
						return "", 127
					})
					// Selection is captured before network; a default is only a selection hint.
					if _, err := f.pool.Exec(context.Background(), `UPDATE credentials SET is_default=true WHERE id=$1`, f.credential); err != nil {
						t.Fatal(err)
					}
					if edited {
						afterOS = func() {
							if _, err := f.pool.Exec(context.Background(), `UPDATE hosts SET username='changed' WHERE id=$1`, f.host); err != nil {
								t.Error(err)
							}
						}
					}
					svc := discovery.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service)
					runctx := correlation.Set(context.Background(), correlation.Generate(correlation.PrefixRequest))
					lease, ok, err := discovery.ClaimRun(runctx, f.pool, f.host)
					if err != nil || !ok {
						t.Fatal("claim", err)
					}
					facts, err := svc.Discover(runctx, f.host, lease)
					var count int
					if queryErr := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM host_system_info WHERE host_id=$1`, f.host).Scan(&count); queryErr != nil {
						t.Fatal(queryErr)
					}
					if edited {
						if err == nil || count != 0 {
							t.Fatal("stale remote result became current", err, count)
						}
					} else {
						if err != nil || count != 1 || facts.OSFamily != "rocky" {
							t.Fatal("protected discovery failed", err, count, facts.OSFamily)
						}
					}
					var hints int
					if queryErr := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM host_connection_profile WHERE host_id=$1 AND ssh_auth_method='password'`, f.host).Scan(&hints); queryErr != nil {
						t.Fatal(queryErr)
					}
					if edited && hints != 0 || !edited && hints != 1 {
						t.Error("origin-bound login hint missing or stale", hints)
					}
					var unresolved int
					if err = f.pool.QueryRow(context.Background(), `SELECT count(*) FROM credprotect_submissions WHERE outcome IS NULL`).Scan(&unresolved); err != nil {
						t.Fatal(err)
					}
					if unresolved != 0 {
						t.Fatal("origin rejection prevented settlement")
					}
					if f.stdinBytes.Load() != 0 {
						t.Fatal("discovery sent an unprofiled sudo password")
					}

				})
			}
		})
	})
}

// @spec system-host-discovery
// @ac AC-35
func TestActualDiscoveryNoFactsIsNotAccountChange(t *testing.T) {
	t.Run("system-host-discovery/AC-35", func(t *testing.T) {
		f := newReadFixture(t, 127, "1001\n", "ops", func(string) (string, int) { return "", 127 })
		if _, err := f.pool.Exec(context.Background(), `UPDATE credentials SET is_default=true WHERE id=$1`, f.credential); err != nil {
			t.Fatal(err)
		}
		svc := discovery.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service)
		ctx := correlation.Set(context.Background(), correlation.Generate(correlation.PrefixRequest))
		lease, ok, err := discovery.ClaimRun(ctx, f.pool, f.host)
		if err != nil || !ok {
			t.Fatal(err)
		}
		_, err = svc.Discover(ctx, f.host, lease)
		if err == nil || pr.Reason(err) != "execution_not_established" {
			t.Error("unobserved facts were mislabeled", err)
		}
		var collected *time.Time
		var failures int
		var status string
		if err = f.pool.QueryRow(ctx, `SELECT os_discovered_at,(SELECT count(*) FROM host_discovery_backoff WHERE host_id=$1) FROM hosts WHERE id=$1`, f.host).Scan(&collected, &failures); err != nil {
			t.Fatal(err)
		}
		if collected != nil || failures != 0 {
			t.Fatal("unknown facts became fresh or host failure")
		}
		if err = f.pool.QueryRow(ctx, `SELECT status FROM job_queue WHERE payload->>'host_id'=$1`, f.host.String()).Scan(&status); err != nil || status != "completed" {
			t.Fatal("lease not completed", status, err)
		}
		enqueued, err := discovery.Enqueue(ctx, f.pool, f.host, time.Now())
		if err != nil || enqueued {
			t.Fatal("unobserved cycle was immediately replayed", enqueued, err)
		}
	})
}
