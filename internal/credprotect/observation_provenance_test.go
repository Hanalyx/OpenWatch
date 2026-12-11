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
			// Every field, found by reflection, changed alone. A field added to
			// ObservationProvenance is covered without editing this test, and
			// one of a type this test cannot change fails it until it can.
			v := reflect.ValueOf(&a).Elem()
			for i := 0; i < v.NumField(); i++ {
				name := v.Type().Field(i).Name
				c := a
				changeField(t, name, reflect.ValueOf(&c).Elem().Field(i))
				if a.Equal(c) || c.Equal(a) {
					t.Errorf("a provenance differing only in %s is equal", name)
				}
			}
			// A capture time carrying a monotonic reading equals its JSON copy,
			// which has none.
			now := a
			now.CapturedAt = time.Now()
			raw, e := json.Marshal(now)
			if e != nil {
				t.Fatal(e)
			}
			var copied ObservationProvenance
			if e = json.Unmarshal(raw, &copied); e != nil {
				t.Fatal(e)
			}
			if !now.Equal(copied) || !copied.Equal(now) {
				t.Error("a provenance is not equal to its JSON copy when its capture time has a monotonic reading")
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

// changeField sets f to a different value of its type.
func changeField(t *testing.T, name string, f reflect.Value) {
	t.Helper()
	if f.Type() == reflect.TypeOf(time.Time{}) {
		f.Set(reflect.ValueOf(f.Interface().(time.Time).Add(time.Nanosecond)))
		return
	}
	switch f.Kind() {
	case reflect.Array:
		if f.Len() == 0 || f.Index(0).Kind() != reflect.Uint8 {
			t.Fatalf("field %s: cannot change an array of %s; extend changeField", name, f.Type().Elem())
		}
		f.Index(0).SetUint(f.Index(0).Uint() ^ 0xff)
	case reflect.String:
		f.SetString(f.String() + "-changed")
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		f.SetInt(f.Int() + 1)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		f.SetUint(f.Uint() + 1)
	case reflect.Bool:
		f.SetBool(!f.Bool())
	default:
		t.Fatalf("field %s: cannot change a %s; extend changeField", name, f.Type())
	}
}
