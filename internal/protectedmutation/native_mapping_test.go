package protectedmutation

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
)

// @spec api-remediation
// @ac AC-34
func TestMutationNativeRollbackReturnFlags(t *testing.T) {
	t.Run("api-remediation/AC-34", func(t *testing.T) {
		for _, tc := range []struct {
			success, partial bool
			want             string
		}{{true, false, "rolled_back"}, {false, false, "failed"}, {true, true, "partially_restored"}, {false, true, "partially_restored"}} {
			raw := &kensaapi.RollbackResult{StepIndex: 3, Mechanism: "fixture", Success: tc.success, PartialRestore: tc.partial, Detail: "operator attention", Source: "manual", ExecutedAt: time.Now().UTC()}
			result, e := mapNativeRollbackReturn(raw)
			if e != nil || result == nil {
				t.Fatal(e)
			}
			if result.Status != tc.want {
				t.Fatal("native rollback flags lost", tc, result.Status)
			}
			var retained kensaapi.RollbackResult
			if e = json.Unmarshal(result.Evidence, &retained); e != nil || !reflect.DeepEqual(*raw, retained) {
				t.Fatal("native rollback evidence changed", e)
			}
			if !tc.success && result.Err != raw.Detail {
				t.Fatal("native failure detail lost")
			}
		}
		if result, e := mapNativeRollbackReturn(nil); result != nil || e != nil {
			t.Fatal("nil return invented evidence", result, e)
		}
	})
}
