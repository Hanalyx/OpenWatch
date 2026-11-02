package retention

import "testing"

// @spec system-retention-sweeper
// @ac AC-21
func TestMutationRetentionPolicy(t *testing.T) {
	t.Run("system-retention-sweeper/AC-21", func(t *testing.T) {
		for _, name := range []string{"mutation_host_heads", "mutation_actions", "mutation_claims", "mutation_entries", "mutation_receipts", "mutation_submission_links"} {
			p, found := Lookup(name)
			expected := StateUndecided
			if name == "mutation_host_heads" {
				expected = StateNever
			}
			if !found || p.State != expected || p.Eligible() || p.TTLColumn != "" || p.Grace != 0 {
				t.Errorf("unsafe or absent mutation retention %s: %+v", name, p)
			}
		}
	})
}
