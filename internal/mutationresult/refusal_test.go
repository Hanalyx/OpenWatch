// @spec api-remediation
//
// AC traceability (this file):
//
//	AC-28  TestCompositionRefusal_OnlyKensaStoreWrapIsTheStore

package mutationresult

import (
	"errors"
	"strings"
	"testing"
)

// @ac AC-28
// AC-28, classification, ported from main's TestComposeFailure (OW-114) to
// the protected path's classifier: only an error that starts with Kensa's
// own store wrap, exactly as pkg/kensa returns it, is the store's. An
// unrelated engine error, Kensa's signing-key error, and the store wrap
// behind another prefix are an engine that could not start. The refusal is
// valid and carries none of Kensa's text; that text stays on the error the
// protected path joins it with, for the log.
func TestCompositionRefusal_OnlyKensaStoreWrapIsTheStore(t *testing.T) {
	t.Run("api-remediation/AC-28", func(t *testing.T) {
		cases := []struct {
			err  error
			want string
		}{
			{errors.New("kensa: open store: store: migrate: file is not a database"), RefusalKensaStoreUnavailable},
			{errors.New("kensa: open store: store: ensure parent dir /x: permission denied"), RefusalKensaStoreUnavailable},
			{errors.New("kensa: new: engine option rejected"), RefusalEngineUnavailable},
			{errors.New("kensa: KENSA_SIGNING_KEY=/k: bad key"), RefusalEngineUnavailable},
			{errors.New("wrapped: kensa: open store: x"), RefusalEngineUnavailable},
			{errors.New("kensa: open store"), RefusalEngineUnavailable},
		}
		for _, c := range cases {
			r := CompositionRefusal(c.err)
			if r.Code != c.want || !r.Valid() {
				t.Errorf("%q: refusal %+v, want %s and valid", c.err, r, c.want)
			}
			for _, raw := range []string{"kensa:", "open store", "/x", "database", "permission denied", "KENSA_SIGNING_KEY"} {
				if strings.Contains(r.Message, raw) {
					t.Errorf("%q: message %q carries raw text %q", c.err, r.Message, raw)
				}
			}
		}
		const store = "the Kensa remediation store could not be opened on this server; " +
			"see docs/runbooks/KENSA_REMEDIATION_STORE.md"
		if got := CompositionRefusal(cases[0].err).Message; got != store {
			t.Errorf("store message = %q, want %q", got, store)
		}
	})
}
