// @spec api-health
//
// AC traceability (this file):
//
//	AC-07  TestRemediationWiring_ServiceUnavailableCode

package kensa

import "testing"

// @ac AC-07
// api-health/AC-07, the boot half: serve reports degraded readiness only
// when Kensa's remediation service itself did not start, a store that would
// not open or an engine that could not start. A missing rule corpus and an
// unusable evidence key keep their own refusals and leave health as it was;
// a wired composition is healthy.
func TestRemediationWiring_ServiceUnavailableCode(t *testing.T) {
	t.Run("api-health/AC-07", func(t *testing.T) {
		cases := []struct {
			code string
			want string
		}{
			{KensaStoreUnavailable, KensaStoreUnavailable},
			{EngineUnavailable, EngineUnavailable},
			{RuleCorpusUnavailable, ""},
			{EvidenceKeyMissing, ""},
			{EvidenceKeyNotConfigured, ""},
			{EvidencePublicKeyMissing, ""},
			{"", ""},
		}
		for _, c := range cases {
			w := RemediationWiring{UnavailableCode: c.code}
			if got := w.ServiceUnavailableCode(); got != c.want {
				t.Errorf("UnavailableCode %q: ServiceUnavailableCode = %q, want %q", c.code, got, c.want)
			}
		}
	})
}
