package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-23
func TestProtectedPreviewSafeFailures(t *testing.T) {
	t.Run("api-remediation/AC-23", func(t *testing.T) {
		secret := errors.New("fixture-private-native-owner-password-command-output")
		for _, c := range []struct {
			reason credprotect.FailureReason
			status int
		}{
			{credprotect.FailureSlotBusy, 409}, {credprotect.FailureAdmissionExpired, 409}, {credprotect.FailurePolicyRefused, 409}, {credprotect.FailureAccountChanged, 409},
			{credprotect.FailureProtectionUnavailable, 503}, {credprotect.FailureNotRecorded, 503},
			{credprotect.FailureTransport, 502}, {credprotect.FailureAuthUnsuccessful, 502},
		} {
			w := httptest.NewRecorder()
			writePlanFailure(w, credprotect.NewAttemptFailure(c.reason, secret, nil))
			if w.Code != c.status || !strings.Contains(w.Body.String(), string(c.reason)) || strings.Contains(w.Body.String(), secret.Error()) {
				t.Fatalf("reason=%s status=%d body=%s", c.reason, w.Code, w.Body.String())
			}
		}
		for _, c := range []struct {
			err    error
			status int
			reason string
		}{{credprotect.NewAttemptFailure(credprotect.FailureSlotBusy, context.DeadlineExceeded, nil), 409, "slot_busy"}, {context.DeadlineExceeded, 504, "timeout"}, {context.Canceled, 409, "canceled"}, {secret, 502, "kensa_error"}} {
			w := httptest.NewRecorder()
			writePlanFailure(w, c.err)
			if w.Code != c.status || !strings.Contains(w.Body.String(), c.reason) || strings.Contains(w.Body.String(), secret.Error()) {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		}
		// Even a caller-constructed AttemptFailure cannot inject an open reason.
		w := httptest.NewRecorder()
		writePlanFailure(w, &credprotect.AttemptFailure{Reason: credprotect.FailureReason(secret.Error())})
		if strings.Contains(w.Body.String(), secret.Error()) {
			t.Fatal("unvalidated reason leaked")
		}
	})
}

func TestPreviewLegacyMessageDoesNotLeakRawError(t *testing.T) {
	w := httptest.NewRecorder()
	writePlanFailure(w, errors.New("fixture-secret-raw-engine-output"))
	if strings.Contains(w.Body.String(), "fixture-secret") {
		t.Fatal("raw engine error leaked")
	}
}

// @spec api-remediation
// @ac AC-23
// Recovery detail on a refusal names blocking submissions and a native-owner
// notice. The preview answers with the same closed status and reason as
// without it, and its body carries neither the blocking IDs nor the notice.
func TestProtectedPreviewFailureHidesRecoveryDetail(t *testing.T) {
	t.Run("api-remediation/AC-23", func(t *testing.T) {
		blocking := []uuid.UUID{uuid.New(), uuid.New()}
		notice := "fixture native owner pid 4242 on machine fixture-host-9f3c holds the slot"
		for _, reason := range []credprotect.FailureReason{credprotect.FailureBlocked, credprotect.FailureSlotBusy, credprotect.FailureRecoveryRequired, credprotect.FailureNotRecorded, credprotect.FailureTransport} {
			plain := httptest.NewRecorder()
			writePlanFailure(plain, credprotect.NewAttemptFailure(reason, nil, nil))
			detailed := httptest.NewRecorder()
			writePlanFailure(detailed, credprotect.NewAttemptFailure(reason, nil, &credprotect.OperationRecovery{State: credprotect.RecoveryRequired, Blocking: blocking, MayBePermanent: true, Notice: notice}))
			if detailed.Code != plain.Code || detailed.Body.String() != plain.Body.String() {
				t.Fatalf("%s: recovery detail changed the answer: %d %s, without it %d %s", reason, detailed.Code, detailed.Body.String(), plain.Code, plain.Body.String())
			}
			body := detailed.Body.String()
			for _, id := range blocking {
				if strings.Contains(body, id.String()) {
					t.Fatalf("%s: body names blocking submission %s", reason, id)
				}
			}
			if strings.Contains(body, "4242") || strings.Contains(body, "fixture-host-9f3c") {
				t.Fatalf("%s: body carries the native-owner notice", reason)
			}
		}
	})
}
