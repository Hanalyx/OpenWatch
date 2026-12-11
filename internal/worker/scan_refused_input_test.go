package worker

import (
	"testing"

	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/google/uuid"
)

// @spec system-worker-subcommand
// @ac AC-26
// A scan refused before any command because a Kensa input is not the
// reviewed one has its own class, and the warning names which input. A
// refused command keeps the command class, and a policy refusal with neither
// stays "read policy".
func TestScanRefusalNamesRefusedInput(t *testing.T) {
	t.Run("system-worker-subcommand/AC-26", func(t *testing.T) {
		for _, c := range []struct {
			reason string
			d      kensa.ReadDiagnostics
			class  string
			input  string
		}{
			{"policy_refused", kensa.ReadDiagnostics{RefusedInput: "corpus"}, "Kensa inputs outside the reviewed catalog", "corpus"},
			{"policy_refused", kensa.ReadDiagnostics{RefusedInput: "variables"}, "Kensa inputs outside the reviewed catalog", "variables"},
			{"policy_refused", kensa.ReadDiagnostics{Unsupported: 1}, "command outside the reviewed catalog", ""},
			{"policy_refused", kensa.ReadDiagnostics{}, "read policy", ""},
			// The field follows the class: a refused command, or a reason
			// other than policy_refused, names no input even if one is set.
			{"policy_refused", kensa.ReadDiagnostics{Unsupported: 1, RefusedInput: "corpus"}, "command outside the reviewed catalog", ""},
			{"protection_unavailable", kensa.ReadDiagnostics{RefusedInput: "corpus"}, "credential protection", ""},
		} {
			attrs := scanRefusalAttrs(uuid.New(), uuid.New(), "", c.reason, c.d)
			fields := map[string]any{}
			for i := 0; i+1 < len(attrs); i += 2 {
				fields[attrs[i].(string)] = attrs[i+1]
			}
			if fields["class"] != c.class {
				t.Errorf("%s %+v: class %v, want %q", c.reason, c.d, fields["class"], c.class)
			}
			got, present := fields["refused_input"]
			if c.input == "" && present || c.input != "" && got != c.input {
				t.Errorf("%s %+v: refused_input %v (present %v), want %q", c.reason, c.d, got, present, c.input)
			}
		}
	})
}
