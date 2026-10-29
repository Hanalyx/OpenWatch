package discovery

import (
	"testing"

	"github.com/Hanalyx/openwatch/internal/connprofile"
)

// @spec system-connection-profile
// @ac AC-08
func TestProtectedDiscoveryRecordsAttributedSSHAuth(t *testing.T) {
	t.Run("system-connection-profile/AC-08", func(t *testing.T) {
		f, svc, _ := discoveryFixture(t, nil, nil)
		ctx := testCtx(t)
		if _, err := svc.Discover(ctx, f.Host, claimLease(t, f.Pool, f.Host)); err != nil {
			t.Fatal(err)
		}
		p, err := connprofile.NewStore(f.Pool).Get(ctx, f.Host)
		if err != nil || p.SSHAuthMethod != connprofile.AuthPassword {
			t.Fatal("observed login hint missing", err)
		}
		var generation int64
		if err = f.Pool.QueryRow(ctx, `SELECT (observation_state->'fields'->'ssh_hint'->>'generation')::bigint FROM host_connection_profile WHERE host_id=$1`, f.Host).Scan(&generation); err != nil || generation < 1 {
			t.Fatal("hint lacks origin generation", err)
		}
	})
}
