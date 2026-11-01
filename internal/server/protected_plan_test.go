package server

import (
	"context"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// @spec api-remediation
// @ac AC-20
func TestProtectedPreviewSafeFailures(t *testing.T) {
	t.Run("api-remediation/AC-20", func(t *testing.T) {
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
