package ssh

import "testing"

// @spec system-ssh-connectivity
// @ac AC-67
func TestInventoryClosedSelection(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-67", func(t *testing.T) {
		s, limits, sudo, err := SelectInventoryCommand("liveness", "liveness-true")
		if err != nil || !sudo || string(s.InputCommand) != "true" || limits.StdoutBytes == 0 {
			t.Fatal("sentinel unavailable", err)
		}
		c, err := productionCatalog()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = c.lookup(s); err != nil {
			t.Fatal(err)
		}
		s.InputCommand[0] = 'x'
		if _, err = c.lookup(s); err == nil {
			t.Fatal("modified command accepted")
		}
		clean, _, _, err := SelectInventoryCommand("liveness", "liveness-true")
		if err != nil || string(clean.InputCommand) != "true" {
			t.Fatal("selection aliases catalog")
		}
		for _, pair := range [][2]string{{"discovery", "liveness-true"}, {"collector", "liveness-true"}, {"liveness", "verify-password"}, {"liveness", "true; id"}, {"kensa", "liveness-true"}, {"liveness", ""}} {
			if _, _, _, err = SelectInventoryCommand(pair[0], pair[1]); err == nil {
				t.Fatal("unknown or foreign command selected", pair)
			}
		}
	})
}
