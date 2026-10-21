package discovery

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/connprofile"
)

// @spec system-credential-protection
// @ac AC-75
func TestDiscoveryAndHintsPreserveAuthRevision(t *testing.T) {
	t.Run("system-credential-protection/AC-75", func(t *testing.T) {
		pool, host, creds := freshDBHost(t)
		ctx := context.Background()
		var before, after int64
		if err := pool.QueryRow(ctx, `SELECT auth_revision FROM hosts WHERE id=$1`, host).Scan(&before); err != nil {
			t.Fatal(err)
		}
		transport := newStubSSHTransport()
		transport.SeedAll()
		service := NewService(pool, nil, nil).WithHostLookup(PoolHostLookup{Pool: pool}).WithCredentialService(creds).WithSSHTransport(transport)
		if _, err := service.Discover(ctx, host, claimLease(t, pool, host)); err != nil {
			t.Fatal(err)
		}
		hints := connprofile.NewStore(pool)
		if err := hints.RecordSSHAuth(ctx, host, connprofile.AuthPassword); err != nil {
			t.Fatal(err)
		}
		if err := hints.RecordSudoMode(ctx, host, connprofile.SudoPassword); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT auth_revision FROM hosts WHERE id=$1`, host).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if after != before {
			t.Fatal("leased facts or learned connection hints changed auth revision")
		}
	})
}
