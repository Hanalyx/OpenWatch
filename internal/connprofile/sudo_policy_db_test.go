package connprofile

import (
	"context"
	"testing"
	"time"
)

// @spec system-connection-profile
// @ac AC-15
func TestSudoPolicyAtomicHints(t *testing.T) {
	t.Run("system-connection-profile/AC-15", func(t *testing.T) {
		s, pool := freshStore(t)
		h := seedHost(t, pool)
		ctx := context.Background()
		for _, v := range []SudoMode{SudoPassword, SudoPassword, SudoNopasswd, SudoPassword} {
			if err := s.RecordSudoMode(ctx, h, v); err != nil {
				t.Fatal(err)
			}
		}
		var epoch, revision int64
		if err := pool.QueryRow(ctx, `SELECT p.epoch,h.auth_revision FROM credprotect_sudo_host_policy p JOIN hosts h ON h.id=p.host_id WHERE h.id=$1`, h).Scan(&epoch, &revision); err != nil {
			t.Fatal(err)
		}
		if epoch != 4 || revision != 1 {
			t.Fatalf("epochs %d auth revision %d", epoch, revision)
		}
		if err := s.RecordSSHAuth(ctx, h, AuthKey); err != nil {
			t.Fatal(err)
		}
		var after int64
		if err := pool.QueryRow(ctx, `SELECT epoch FROM credprotect_sudo_host_policy WHERE host_id=$1`, h).Scan(&after); err != nil || after != epoch {
			t.Fatal("SSH-only edit invalidated sudo", err)
		}
	})
}

// @spec system-connection-profile
// @ac AC-16
func TestSudoPolicyGuardWait(t *testing.T) {
	t.Run("system-connection-profile/AC-16", func(t *testing.T) {
		s, pool := freshStore(t)
		h := seedHost(t, pool)
		ctx := context.Background()
		tx, err := pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		if _, err = tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, h); err != nil {
			t.Fatal(err)
		}
		wait, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
		defer cancel()
		if err = s.RecordSudoMode(wait, h, SudoPassword); err == nil {
			t.Fatal("writer bypassed guard")
		}
		_ = tx.Rollback(ctx)
		if err = s.RecordSudoMode(ctx, h, SudoPassword); err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, `UPDATE host_connection_profile SET sudo_mode='nopasswd' WHERE host_id=$1`, h); err == nil {
			t.Fatal("unguarded edit admitted")
		}
	})
}
