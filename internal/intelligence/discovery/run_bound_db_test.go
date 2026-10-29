package discovery

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	gossh "github.com/gliderlabs/ssh"
)

// @spec system-host-discovery
// @ac AC-31
func TestDiscover_RunIsBounded(t *testing.T) {
	t.Run("system-host-discovery/AC-31", func(t *testing.T) {
		for _, mode := range []string{"no_banner", "command_hang", "peer_disconnect"} {
			t.Run(mode, func(t *testing.T) {
				entered := make(chan struct{}, 1)
				f := readfixture.New(t, func(s gossh.Session) {
					select {
					case entered <- struct{}{}:
					default:
					}
					if mode == "peer_disconnect" {
						_ = s.Close()
						return
					}
					<-s.Context().Done()
				})
				ctx := testCtx(t)
				if mode == "no_banner" {
					listener, err := net.Listen("tcp", "127.0.0.1:0")
					if err != nil {
						t.Fatal(err)
					}
					var wg sync.WaitGroup
					wg.Add(1)
					go func() {
						defer wg.Done()
						conn, e := listener.Accept()
						if e == nil {
							defer conn.Close()
							_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
							_, _ = io.Copy(io.Discard, conn)
						}
					}()
					t.Cleanup(func() { _ = listener.Close(); wg.Wait() })
					if _, err = f.Pool.Exec(ctx, `UPDATE hosts SET port=$2 WHERE id=$1`, f.Host, listener.Addr().(*net.TCPAddr).Port); err != nil {
						t.Fatal(err)
					}
				}
				svc := NewService(f.Pool, nil, nil).WithProtectedReads(f.Process.Observations(), f.Reads).WithRunTimeout(12 * time.Second).WithConnectivityLoader(func(context.Context) (systemconfig.ConnectivityConfig, error) {
					cfg := systemconfig.DefaultConnectivity()
					cfg.TimeoutSec = 1
					return cfg, nil
				})
				lease := claimLease(t, f.Pool, f.Host)
				start := time.Now()
				facts, err := svc.Discover(ctx, f.Host, lease)
				if err == nil || time.Since(start) > 12*time.Second {
					t.Fatal("run exceeded budget or succeeded", err)
				}
				if mode != "no_banner" {
					select {
					case <-entered:
					default:
						t.Fatal("command phase was not exercised")
					}
				}
				var unresolved int
				if e := f.Pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_submissions WHERE outcome IS NULL`).Scan(&unresolved); e != nil || unresolved != 0 {
					t.Fatal("termination lost settlement", e)
				}
				status, _ := jobState(t, f.Pool, lease.JobID)
				if errors.Is(err, credprotect.ErrAccountSnapshotChanged) {
					t.Fatal("transport failure mislabeled", err)
				}
				if facts.Attempts[CatOSRelease] != "transport" {
					t.Error("field attempt lost transport reason", facts.Attempts[CatOSRelease])
				}
				var failures int
				if e := f.Pool.QueryRow(ctx, `SELECT coalesce((SELECT consecutive_failures FROM host_discovery_backoff WHERE host_id=$1),0)`, f.Host).Scan(&failures); e != nil {
					t.Fatal(e)
				}
				if status != "failed" || failures != 1 {
					t.Fatalf("transport failure must fail job and back off exactly once: status=%s failures=%d cause=%v", status, failures, err)
				}
			})
		}
		if got := NewService(nil, nil, nil).WithRunTimeout(RunTimeout + time.Hour).runTimeout; got != RunTimeout {
			t.Fatal("timeout cap lost")
		}
		if RunTimeout >= StaleDeadline {
			t.Fatal("run exceeds stale lease bound")
		}
	})
}
