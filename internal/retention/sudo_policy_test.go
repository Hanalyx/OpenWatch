package retention

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

// @spec system-retention-sweeper
// @ac AC-18
func TestSudoPolicyRetention(t *testing.T) {
	t.Run("system-retention-sweeper/AC-18", func(t *testing.T) {
		for _, suffix := range []string{"host_policy", "account_gates", "challenges", "evidence", "profiles", "submission_bindings", "revocations", "policy_events"} {
			p, ok := Lookup("credprotect_sudo_" + suffix)
			if !ok || p.State != StateNever || p.TTLColumn != "" || p.Grace != 0 || p.Reason == "" {
				t.Fatal("missing retention decision", suffix)
			}
		}
		pool := freshPool(t)
		ctx := context.Background()
		user := seedUser(t, pool)
		h := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'retention','192.0.2.1',$2)`, h, user); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, h); err != nil {
			t.Fatal(err)
		}
		if err := NewSweeper(pool, nil).Sweep(ctx); err != nil {
			t.Fatal(err)
		}
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_sudo_host_policy WHERE host_id=$1`, h).Scan(&n); err != nil || n != 1 {
			t.Fatal("sweep lost policy", err)
		}
		if _, err := pool.Exec(ctx, `DELETE FROM credprotect_sudo_host_policy WHERE host_id=$1`, h); err == nil {
			t.Fatal("unreferenced row removed")
		}
	})
}
