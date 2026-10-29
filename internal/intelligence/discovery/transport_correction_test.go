package discovery

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	gossh "github.com/gliderlabs/ssh"
)

// @spec system-host-discovery
// @ac AC-30
// @ac AC-31
func TestDiscoveryPartialTransportFailureAndLocalCancellation(t *testing.T) {
	t.Run("system-host-discovery/AC-30", func(t *testing.T) {
		t.Run("system-host-discovery/AC-31", func(t *testing.T) {
			for _, mode := range []string{"transport", "caller-command-cancel", "caller-handshake-cancel"} {
				t.Run(mode, func(t *testing.T) {
					ctx, cancel := context.WithCancel(testCtx(t))
					defer cancel()
					f := readfixture.NewWithAuthBarrier(t, func(s gossh.Session) {
						if strings.Contains(s.RawCommand(), "/etc/os-release") {
							_, _ = io.WriteString(s, "NAME=Fixture\nID=rocky\nVERSION_ID=9\n")
							_ = s.Exit(0)
							return
						}
						if mode == "caller-command-cancel" {
							cancel()
						}
						<-s.Context().Done()
					}, func(gossh.Context) {
						if mode == "caller-handshake-cancel" {
							cancel()
						}
					})
					svc := NewService(f.Pool, nil, nil).WithProtectedReads(f.Process.Observations(), f.Reads).WithRunTimeout(12 * time.Second).WithConnectivityLoader(func(context.Context) (systemconfig.ConnectivityConfig, error) {
						cfg := systemconfig.DefaultConnectivity()
						cfg.TimeoutSec = 1
						return cfg, nil
					})
					lease := claimLease(t, f.Pool, f.Host)
					facts, err := svc.Discover(ctx, f.Host, lease)
					if err == nil {
						t.Fatal("incomplete transport became success")
					}
					record := context.Background()
					status, _ := jobState(t, f.Pool, lease.JobID)
					var failures, unsettled int
					if e := f.Pool.QueryRow(record, `SELECT coalesce((SELECT consecutive_failures FROM host_discovery_backoff WHERE host_id=$1),0),(SELECT count(*) FROM credprotect_submissions WHERE outcome IS NULL OR slot_held)`, f.Host).Scan(&failures, &unsettled); e != nil {
						t.Fatal(e)
					}
					if unsettled != 0 {
						t.Fatal("failed or canceled login lost settlement", unsettled)
					}
					if mode == "transport" {
						var failure *credprotect.AttemptFailure
						if status != "failed" || failures != 1 || !errors.As(err, &failure) || failure.Reason != credprotect.FailureTransport {
							t.Error("transport error lost behind later refusal", status, failures, err)
						}
						if facts.Attempts[CatUname] != "transport" {
							t.Error("partial field attempt lost transport reason", facts.Attempts[CatUname])
						}
						if facts.OSFamily != "rocky" {
							t.Error("partial result lost", facts.OSFamily)
						}
					} else if status != "completed" || failures != 0 || !errors.Is(err, context.Canceled) {
						t.Error("caller cancellation became host backoff", status, failures, err)
					}
					if mode != "transport" {
						for _, reason := range facts.Attempts {
							if reason == "transport" {
								t.Error("caller cancellation relabeled as network failure")
							}
						}
					}
					if mode != "caller-handshake-cancel" {
						var family string
						if e := f.Pool.QueryRow(record, `SELECT os_family FROM host_system_info WHERE host_id=$1`, f.Host).Scan(&family); e != nil || family != "rocky" {
							t.Error("partial facts were not saved", family, e)
						}
					}
				})
			}
		})
	})
}
