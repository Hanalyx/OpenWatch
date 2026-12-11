package credprotect

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/google/uuid"
)

func provenanceFixture() ObservationProvenance {
	return ObservationProvenance{OperationID: uuid.New(), HostID: uuid.New(), CredentialID: uuid.New(), HostRevision: 3, CredentialRevision: 4, Hostname: "host-a", Endpoint: "192.0.2.10", Port: 22, Username: "operator", Generation: 7, CapturedAt: time.Date(2026, 10, 19, 12, 0, 0, 123456789, time.UTC)}
}

// @spec system-credential-protection
// @ac AC-117
// The locations are built explicitly, so none of these depend on the host's
// time zone.
func TestObservationProvenanceComparesInstants(t *testing.T) {
	t.Run("system-credential-protection/AC-117", func(t *testing.T) {
		east := time.FixedZone("east", 5*60*60)
		t.Run("equal", func(t *testing.T) {
			a := provenanceFixture()
			b := a
			b.CapturedAt = b.CapturedAt.In(east)
			if !a.Equal(b) || !b.Equal(a) {
				t.Fatal("the same provenance with its capture time in another location is not equal")
			}
			changes := map[string]func(*ObservationProvenance){
				"OperationID":        func(p *ObservationProvenance) { p.OperationID = uuid.New() },
				"HostID":             func(p *ObservationProvenance) { p.HostID = uuid.New() },
				"CredentialID":       func(p *ObservationProvenance) { p.CredentialID = uuid.New() },
				"HostRevision":       func(p *ObservationProvenance) { p.HostRevision++ },
				"CredentialRevision": func(p *ObservationProvenance) { p.CredentialRevision++ },
				"Hostname":           func(p *ObservationProvenance) { p.Hostname = "host-b" },
				"Endpoint":           func(p *ObservationProvenance) { p.Endpoint = "192.0.2.11" },
				"Port":               func(p *ObservationProvenance) { p.Port++ },
				"Username":           func(p *ObservationProvenance) { p.Username = "other" },
				"Generation":         func(p *ObservationProvenance) { p.Generation++ },
				"CapturedAt":         func(p *ObservationProvenance) { p.CapturedAt = p.CapturedAt.Add(time.Nanosecond) },
			}
			if n := reflect.TypeOf(ObservationProvenance{}).NumField(); n != len(changes) {
				t.Fatalf("ObservationProvenance has %d fields and this test changes %d; cover the new field", n, len(changes))
			}
			for name, change := range changes {
				c := a
				change(&c)
				if a.Equal(c) || c.Equal(a) {
					t.Errorf("a provenance differing in %s is equal", name)
				}
			}
		})
		t.Run("json_decodes_utc", func(t *testing.T) {
			a := provenanceFixture()
			raw, e := json.Marshal(a)
			if e != nil {
				t.Fatal(e)
			}
			var m map[string]any
			if e = json.Unmarshal(raw, &m); e != nil {
				t.Fatal(e)
			}
			m["captured_at"] = a.CapturedAt.In(east).Format(time.RFC3339Nano)
			if raw, e = json.Marshal(m); e != nil {
				t.Fatal(e)
			}
			var field ObservedField
			if e = json.Unmarshal([]byte(`{"attempt_origin":`+string(raw)+`,"value_origin":`+string(raw)+`}`), &field); e != nil {
				t.Fatal(e)
			}
			for name, p := range map[string]ObservationProvenance{"attempt_origin": field.AttemptOrigin, "value_origin": *field.ValueOrigin} {
				if p.CapturedAt.Location() != time.UTC || !p.CapturedAt.Equal(a.CapturedAt) {
					t.Errorf("%s decoded captured_at %v in %v, want %v in UTC", name, p.CapturedAt, p.CapturedAt.Location(), a.CapturedAt)
				}
				if p != a {
					t.Errorf("%s decoded %+v, want %+v", name, p, a)
				}
			}
		})
		t.Run("fresh_coverage", func(t *testing.T) {
			a := provenanceFixture()
			b := a
			b.CapturedAt = b.CapturedAt.In(east)
			later := a
			later.CapturedAt = later.CapturedAt.Add(time.Nanosecond)
			state := func(second ObservationProvenance) ObservationState {
				s := NewObservationState()
				s.Fields["a"] = ObservedField{Generation: a.Generation, Evaluation: ObservationEvaluated, AttemptOrigin: a, ValueOrigin: &a}
				s.Fields["b"] = ObservedField{Generation: second.Generation, Evaluation: ObservationEvaluated, AttemptOrigin: second, ValueOrigin: &second}
				return s
			}
			if !state(b).FreshCoverage("a", "b") {
				t.Error("one origin read back in two locations is not fresh coverage")
			}
			if state(later).FreshCoverage("a", "b") {
				t.Error("two origins one nanosecond apart are fresh coverage")
			}
		})
	})
}
