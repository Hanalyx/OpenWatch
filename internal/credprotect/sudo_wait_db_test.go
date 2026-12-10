//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-84
func TestSudoIssuanceWriteWait(t *testing.T) {
	t.Run("system-credential-protection/AC-84", func(t *testing.T) {
		sf := newSudoFixture(t)
		sf.f.StoreBase().clock = nil
		ctx := boundedCtx(t)
		sf.issuer.source.duration = 2 * time.Second
		c := sf.begin(t)
		hold := sf.f.holdTx(ctx, `LOCK TABLE credprotect_sudo_profiles IN SHARE MODE`)
		done := make(chan error, 1)
		go func() { _, err := sf.issuer.Commit(ctx, c, sf.artifact(c)); done <- err }()
		hold.awaitWaiter(ctx, "credprotect_sudo_profiles", c.context.NotAfter, done)
		sf.f.untilDatabaseTime(ctx, c.context.NotAfter)
		hold.release(ctx)
		if err := receive(t, ctx, done); err == nil {
			t.Fatal("issuance passed deadline during profile write")
		}
		if sudoCount(t, sf.f, "credprotect_sudo_evidence") != 0 || sudoCount(t, sf.f, "credprotect_sudo_profiles") != 0 {
			t.Fatal("late issuance left partial rows")
		}
	})
}

// @spec system-credential-protection
// @ac AC-86
func TestSudoPassageWriteWait(t *testing.T) {
	t.Run("system-credential-protection/AC-86", func(t *testing.T) {
		sf := newSudoFixture(t)
		sf.f.StoreBase().clock = nil
		ctx := boundedCtx(t)
		// The fixture source's lifetime and artifact are both constrained to this short window.
		sf.issuer.source.lifetime = 2 * time.Second
		c := sf.begin(t)
		// Use the authenticated fixture encoder rather than caller-provided checked claims.
		raw := fixtureShortReceipt(sf, c, 2*time.Second)
		ref, err := sf.issuer.Commit(ctx, c, raw)
		if err != nil {
			t.Fatal(err)
		}
		sub := sf.reserve(t, ref)
		hold := sf.f.holdTx(ctx, `LOCK TABLE credprotect_submissions IN SHARE MODE`)
		done := make(chan error, 1)
		go func() { done <- sf.f.StoreBase().Fence(ctx, sub.ID, FenceSudoLaunch, sf.auth) }()
		expires := c.context.StartedAt.Add(2 * time.Second)
		hold.awaitWaiter(ctx, "credprotect_submissions", expires, done)
		sf.f.untilDatabaseTime(ctx, expires)
		hold.release(ctx)
		err = receive(t, ctx, done)
		if err == nil {
			t.Fatal("expired passage committed after write wait")
		}
		if !errors.Is(err, ErrSudoProfileStale) {
			t.Fatalf("profile expiry lost its refusal identity after passage write: %v", err)
		}
		sf.f.wantPassage(sub.ID, "unpassed", "", time.Time{})
	})
}

// @spec system-credential-protection
// @ac AC-94
func TestSudoFenceDeleteOrder(t *testing.T) {
	t.Run("system-credential-protection/AC-94", func(t *testing.T) {
		sf := newSudoFixture(t)
		sub := sf.reserve(t, sf.issue(t))
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		hold := sf.f.holdTx(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, sf.host)
		done := make(chan error, 1)
		go func() { done <- sf.f.StoreBase().Fence(ctx, sub.ID, FenceSudoLaunch, sf.auth) }()
		// The fence waits at the guard before taking its submission lock. Deletion can
		// therefore perform FK updates to that submission without a parent/child cycle.
		hold.awaitWaiter(ctx, "", time.Now().Add(2*time.Second), done)
		if _, err := hold.tx.Exec(ctx, `DELETE FROM hosts WHERE id=$1`, sf.host); err != nil {
			t.Fatal(err)
		}
		if err := hold.tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		if err := receive(t, ctx, done); err == nil {
			t.Fatal("deleted host admitted")
		}
	})
}
