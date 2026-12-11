//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
)

// @spec system-credential-protection
// @ac AC-113
func TestMutationOriginConsumers(t *testing.T) {
	t.Run("system-credential-protection/AC-113", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		host, credential := f.host(), f.cred("mutation-owner")
		for _, kind := range []ObservationConsumer{"kensa_apply", "kensa_rollback"} {
			o, e := f.store.CaptureObservation(ctx, ObservationSelection{HostID: host, CredentialID: credential, Consumer: kind})
			if e != nil {
				t.Errorf("closed mutation origin %s refused: %v", kind, e)
				continue
			}
			if o.Consumer() != kind {
				t.Error("mutation origin relabeled")
			}
		}
	})
}
