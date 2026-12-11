package collector

import (
	"testing"

	"github.com/Hanalyx/openwatch/internal/connprofile"
)

// @spec system-ssh-connectivity
// @ac AC-11
// @ac AC-12
// @ac AC-14
func TestCollectorUnprofiledCommandsNeverFallback(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-11", func(t *testing.T) {
		t.Run("system-ssh-connectivity/AC-12", func(t *testing.T) {
			t.Run("system-ssh-connectivity/AC-14", func(t *testing.T) {
				for _, denied := range []bool{false, true} {
					for _, allowed := range []bool{false, true} {
						f, svc, commands := collectorFixture(t, nil, nil)
						commands.denyShadow = denied
						f.Policy.Allow = allowed
						ctx := testCtx(t)
						if err := connprofile.NewStore(f.Pool).RecordSudoMode(ctx, f.Host, connprofile.SudoPassword); err != nil {
							t.Fatal(err)
						}
						if _, err := svc.RunCycle(ctx, f.Host); err != nil {
							t.Fatal(err)
						}
						if f.StdinBytes.Load() != 0 {
							t.Fatal("unprofiled password replay after cached result")
						}
					}
				}
			})
		})
	})
}
