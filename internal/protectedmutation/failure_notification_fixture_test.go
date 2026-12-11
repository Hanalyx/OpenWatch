//go:build openwatch_adapter_fixture

package protectedmutation

import (
	"errors"
	"strings"
	"testing"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-27
// AC-27 on the protected terminal path: the failure notification every
// remediation:execute holder reads carries the fixed guidance, then
// "Reason: " and a fixed line for the outcome. A refused apply gets "Remediation did not
// start: ", the code's fixed notice and ". No host change was made.", never
// the refusal's message, which names the key path. An apply Kensa could not
// prove left the host unchanged gets the inspect-host line, and a plain
// failure the open-the-request line; Kensa's text, read back from the
// stored row, is never in the body.
func TestProtectedFailureNotificationCarriesFixedReason(t *testing.T) {
	const (
		guidance = "The operation did not complete successfully. Evidence is retained. Inspect the host. Reason: "
		sentinel = "SENTINEL-kensa-internal-/etc/x"
		keyPath  = "/srv/SENTINEL-server-key-dir/evidence.key"
	)
	recipient := func(t *testing.T, f *storeFixture) {
		t.Helper()
		if _, e := f.pool.Exec(f.ctx, "INSERT INTO user_roles(user_id,role_id) SELECT requested_by,'security_admin' FROM remediation_requests WHERE id=$1", f.request); e != nil {
			t.Fatal(e)
		}
	}
	body := func(t *testing.T, f *storeFixture) string {
		t.Helper()
		var b string
		var n int
		if e := f.pool.QueryRow(f.ctx, "SELECT count(*), COALESCE(max(body),'') FROM notifications WHERE kind='remediation_failed' AND host_id=$1", f.host).Scan(&n, &b); e != nil {
			t.Fatal(e)
		}
		if n != 1 {
			t.Fatalf("%d failure notifications, want 1", n)
		}
		if strings.Contains(b, "SENTINEL") {
			t.Fatalf("the notification body carries engine or server text: %q", b)
		}
		return b
	}
	engine := func(t *testing.T, unchanged bool, want string) {
		t.Helper()
		txn := kensaapi.TransactionResult{TransactionID: uuid.New(), Status: kensaapi.StatusErrored, HostUnchanged: unchanged, Error: errors.New(sentinel)}
		f, claim, frozen, err := envelopeApply(t, txn)
		if err != nil {
			t.Fatal(err)
		}
		recipient(t, f)
		if _, err = f.store.Finalize(f.ctx, claim, frozen); err != nil {
			t.Fatal(err)
		}
		if got := body(t, f); got != guidance+want {
			t.Fatalf("body %q, want %q", got, guidance+want)
		}
	}
	t.Run("api-remediation/AC-27", func(t *testing.T) {
		t.Run("apply_refused_before_host_contact", func(t *testing.T) {
			f := newStoreFixture(t, true)
			recipient(t, f)
			recordNotStarted(t, f, &mutationresult.Refusal{Code: mutationresult.RefusalEvidenceKeyMissing, Message: "the Kensa evidence signing key " + keyPath + " does not exist"}, documentVersion)
			want := "Remediation did not start: the Kensa evidence signing key does not exist. No host change was made."
			if got := body(t, f); got != guidance+want {
				t.Fatalf("body %q, want %q", got, guidance+want)
			}
		})
		t.Run("apply_unconfirmed_host", func(t *testing.T) {
			engine(t, false, "Remediation did not complete, and the host may have been changed. Inspect this host and open the request for the reason.")
		})
		t.Run("apply_failed", func(t *testing.T) {
			engine(t, true, "Remediation did not complete. Open the request for the reason.")
		})
	})
}
