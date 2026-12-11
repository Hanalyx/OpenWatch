//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
)

// @spec system-credential-protection
// @ac AC-63
func TestAccountSnapshotEffectiveLogin(t *testing.T) {
	t.Run("system-credential-protection/AC-63", func(t *testing.T) {
		f := newFixture(t)
		h, c := f.host(), f.cred(" CredentialA ")
		ctx := context.Background()
		for _, override := range []any{nil, "", " OverrideB "} {
			if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username=$2 WHERE id=$1`, h, override); err != nil {
				t.Fatal(err)
			}
			a, err := f.store.PrepareAccount(ctx, h, c)
			if err != nil {
				t.Fatalf("metadata preparation must return checked effective account: %v", err)
			}
			want := " CredentialA "
			if override == " OverrideB " {
				want = " OverrideB "
			}
			if a.Username() != want || a.HostID() != h || a.CredentialID() != c {
				t.Fatalf("snapshot did not bind exact effective login %q", want)
			}
			ip, port := a.Endpoint()
			if ip.String() != "192.0.2.10" || port != 22 {
				t.Fatalf("unbound endpoint %s:%d", ip, port)
			}
		}
	})
}
