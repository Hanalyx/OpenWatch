package discovery

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/queue"
)

// @spec system-connection-profile
// @ac AC-14
func TestDiscover_ProfileLearningIsLeased(t *testing.T) {
	t.Run("system-connection-profile/AC-14", func(t *testing.T) {
		f, svc, commands := discoveryFixture(t, nil, nil)
		commands.firewall = true
		ctx := testCtx(t)
		store := connprofile.NewStore(f.Pool)
		lease := claimLease(t, f.Pool, f.Host)
		var once sync.Once
		commands.onCommand = func() {
			once.Do(func() {
				if _, err := f.Pool.Exec(ctx, `UPDATE job_queue SET locked_at=now()-make_interval(secs=>$2) WHERE id=$1`, lease.JobID, (StaleDeadline + time.Minute).Seconds()); err != nil {
					t.Error(err)
				}
				if n, err := RetireStaleJobs(ctx, f.Pool, time.Now()); err != nil || n != 1 {
					t.Error(n, err)
				}
				if err := connprofile.Upsert(ctx, f.Pool, f.Host, connprofile.AuthKey, connprofile.SudoRoot); err != nil {
					t.Error(err)
				}
			})
		}
		if _, err := svc.Discover(ctx, f.Host, lease); !errors.Is(err, queue.ErrLeaseLost) {
			t.Fatal(err)
		}
		p, err := store.Get(ctx, f.Host)
		if err != nil || p.SSHAuthMethod != connprofile.AuthKey || p.SudoMode != connprofile.SudoRoot {
			t.Fatal("lost lease changed hints", p, err)
		}
		commands.onCommand = nil
		if _, err = svc.Discover(ctx, f.Host, claimLease(t, f.Pool, f.Host)); err != nil {
			t.Fatal(err)
		}
		p, err = store.Get(ctx, f.Host)
		if err != nil || p.SSHAuthMethod != connprofile.AuthPassword || p.SudoMode != connprofile.SudoNopasswd {
			t.Fatal("leased hints missing", p, err)
		}
	})
}
