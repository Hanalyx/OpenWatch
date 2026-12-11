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
			d     kensa.ReadDiagnostics
			class string
			input string
		}{
			{kensa.ReadDiagnostics{RefusedInput: "corpus"}, "Kensa inputs outside the reviewed catalog", "corpus"},
			{kensa.ReadDiagnostics{RefusedInput: "variables"}, "Kensa inputs outside the reviewed catalog", "variables"},
			{kensa.ReadDiagnostics{Unsupported: 1}, "command outside the reviewed catalog", ""},
			{kensa.ReadDiagnostics{}, "read policy", ""},
		} {
			attrs := scanRefusalAttrs(uuid.New(), uuid.New(), "", "policy_refused", c.d)
			fields := map[string]any{}
			for i := 0; i+1 < len(attrs); i += 2 {
				fields[attrs[i].(string)] = attrs[i+1]
			}
			if fields["class"] != c.class {
				t.Errorf("%+v: class %v, want %q", c.d, fields["class"], c.class)
			}
			got, present := fields["refused_input"]
			if c.input == "" && present || c.input != "" && got != c.input {
				t.Errorf("%+v: refused_input %v (present %v), want %q", c.d, got, present, c.input)
			}
		}
		// The input is named only for a policy refusal.
		if class := scanRefusalClass("protection_unavailable", kensa.ReadDiagnostics{RefusedInput: "corpus"}); class != "credential protection" {
			t.Errorf("protection_unavailable with a refused input: %q, want credential protection", class)
		}
	})
}
