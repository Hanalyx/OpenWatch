package discovery

import (
	"testing"

	"github.com/Hanalyx/openwatch/internal/connprofile"
)

// @spec system-ssh-connectivity
// @ac AC-20
// @ac AC-21
// @spec system-connection-profile
// @ac AC-11
func TestProtectedFirewallNeverFallsBackAndSavesHints(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-20", func(t *testing.T) {
		t.Run("system-ssh-connectivity/AC-21", func(t *testing.T) {
			t.Run("system-connection-profile/AC-11", func(t *testing.T) {
				for _, success := range []bool{false, true} {
					for _, allow := range []bool{false, true} {
						f, svc, commands := discoveryFixture(t, nil, nil)
						commands.firewall = success
						f.Policy.Allow = allow
						ctx := testCtx(t)
						if err := connprofile.NewStore(f.Pool).RecordSudoMode(ctx, f.Host, connprofile.SudoPassword); err != nil {
							t.Fatal(err)
						}
						facts, err := svc.Discover(ctx, f.Host, claimLease(t, f.Pool, f.Host))
						if err != nil {
							t.Fatal(err)
						}
						if f.StdinBytes.Load() != 0 || facts.Observed[CatFirewall] != success {
							t.Fatal("cached firewall replay or false observation")
						}
						p, err := connprofile.NewStore(f.Pool).Get(ctx, f.Host)
						if err != nil {
							t.Fatal(err)
						}
						if success && p.SudoMode != connprofile.SudoNopasswd {
							t.Fatal("successful hint missing")
						}
						if !success && p.SudoMode != connprofile.SudoPassword {
							t.Fatal("unobserved hint was replaced")
						}
					}
				}
			})
		})
	})
}
