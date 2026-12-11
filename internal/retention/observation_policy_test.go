package retention

import "testing"

// @spec system-retention-sweeper
// @ac AC-01
// @ac AC-02
func TestObservationHeadRetention(t *testing.T) {
	t.Run("system-retention-sweeper/AC-01", func(t *testing.T) {
		p, ok := Lookup("host_observation_heads")
		if !ok || p.State != StateNever || p.TTLColumn != "" || p.Grace != 0 || p.Reason == "" {
			t.Fatal("missing non-expiring observation ordering retention", p)
		}
	})
	t.Run("system-retention-sweeper/AC-02", func(t *testing.T) {
		p, ok := Lookup("host_observation_heads")
		if !ok || p.Eligible() {
			t.Fatal("head eligible for sweeping")
		}
	})
}
