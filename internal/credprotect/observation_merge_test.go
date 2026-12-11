//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// @spec system-os-intelligence
// @ac AC-24
func TestObservationMergeOrder(t *testing.T) {
	t.Run("system-os-intelligence/AC-24", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		h, c := f.host(), f.cred("fields")
		capture := func() ObservationOrigin {
			o, e := f.store.CaptureObservation(ctx, ObservationSelection{HostID: h, CredentialID: c, Consumer: ObservationCollector})
			if e != nil {
				t.Fatal(e)
			}
			return o
		}
		old, newer := capture(), capture()
		state := NewObservationState()
		save := func(o ObservationOrigin, fields map[string]FieldObservation) ObservationMerge {
			var result ObservationMerge
			e := f.store.WithObservationWrite(ctx, o, func(w ObservationWrite) error {
				var err error
				result, err = MergeObservations(state, w, fields)
				return err
			})
			if e != nil {
				t.Fatal(e)
			}
			state = result.State
			return result
		}
		good := func(v string) FieldObservation {
			return FieldObservation{Evaluation: ObservationEvaluated, Value: json.RawMessage(v), ObservedAt: time.Now()}
		}
		save(newer, map[string]FieldObservation{"users.passwd": good(`{"alice":{"uid":1000}}`)})
		result := save(old, map[string]FieldObservation{"users.passwd": {Evaluation: ObservationNotEvaluated, Reason: "blocked"}, "groups": good(`{"ops":["alice"]}`)})
		if len(result.Applied) != 1 || !result.Applied["groups"] {
			t.Fatal("wrong disjoint merge", result.Applied)
		}
		if state.Fields["users.passwd"].Evaluation != ObservationEvaluated {
			t.Fatal("old refusal replaced success")
		}
		if save(newer, map[string]FieldObservation{"users.passwd": good(`{}`)}).Applied["users.passwd"] {
			t.Fatal("duplicate applied")
		}
		latest := capture()
		save(latest, map[string]FieldObservation{"users.passwd": {Evaluation: ObservationNotEvaluated, Reason: "slot_busy"}})
		save(newer, map[string]FieldObservation{"users.passwd": good(`{}`)})
		if state.Fields["users.passwd"].Evaluation != ObservationNotEvaluated || string(state.Fields["users.passwd"].Value) != `{"alice":{"uid":1000}}` {
			t.Fatal("skip lost old value or old success renewed freshness")
		}
	})
}

// @spec system-credential-protection
// @ac AC-110
func TestObservationMetadataSchemaRejectsMissingKeys(t *testing.T) {
	t.Run("system-credential-protection/AC-110", func(t *testing.T) {
		f := newFixture(t)
		h := f.host()
		ctx := context.Background()
		for _, raw := range []string{`{}`, `{"version":1}`, `{"fields":{}}`, `{"version":2,"fields":{}}`, `{"version":1,"fields":[]}`} {
			if _, err := f.pool.Exec(ctx, `INSERT INTO host_liveness(host_id,observation_state) VALUES($1,$2::jsonb) ON CONFLICT(host_id) DO UPDATE SET observation_state=EXCLUDED.observation_state`, h, raw); err == nil {
				t.Fatal("invalid observation metadata accepted", raw)
			}
		}
	})
}
