package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
)

// @spec api-remediation
// @ac AC-30
func TestProtectedPreviewSafeFailures(t *testing.T) {
	t.Run("api-remediation/AC-30", func(t *testing.T) {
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
// @ac AC-30
// Recovery detail on a refusal names blocking submissions and a native-owner
// notice. The preview answers with the same closed status and reason as
// without it, and its body carries neither the blocking IDs nor the notice.
func TestProtectedPreviewFailureHidesRecoveryDetail(t *testing.T) {
	t.Run("api-remediation/AC-30", func(t *testing.T) {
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

// @spec api-remediation
// @ac AC-13
// The operator keeps the distinctions main's planFailureMessage gave: host key
// not trusted, credential not decrypted, host busy and timed out. Each is a
// closed answer of its own, told apart by status, code, retryability and
// detail.reason under a fixed message, and none carries the error text.
func TestProtectedPlanFailureDistinctions(t *testing.T) {
	t.Run("api-remediation/AC-13", func(t *testing.T) {
		secret := errors.New("fixture-wrapped-cause 192.0.2.10:22 ssh: handshake failed")
		rows := []struct {
			distinction string
			err         error
			status      int
			code, fault string
			retryable   bool
			message     string
			reason      string
		}{
			{"host key not trusted", credprotect.NewAttemptFailure(credprotect.FailureHostKeyRefused, secret, nil), 409, "remediation.plan_refused", "policy", false, "the protected preview was refused; review the reported reason", "host_key_refused"},
			{"credential could not be decrypted", credprotect.NewAttemptFailure(credprotect.FailureLocalDecryptFailed, secret, nil), 503, "remediation.plan_unavailable", "server", false, "the dependencies needed for a protected preview are unavailable", "local_decrypt_failed"},
			{"host busy", credprotect.NewAttemptFailure(credprotect.FailureSlotBusy, secret, nil), 409, "remediation.plan_refused", "policy", true, "the protected preview was refused; review the reported reason", "slot_busy"},
			{"timed out", fmt.Errorf("preview: %w: %v", context.DeadlineExceeded, secret), 504, "remediation.plan_timeout", "external", false, "the original preview deadline expired", "timeout"},
		}
		seen := map[string]string{}
		for _, row := range rows {
			w := httptest.NewRecorder()
			writePlanFailure(w, row.err)
			var body struct {
				Error struct {
					Code      string         `json:"code"`
					Fault     string         `json:"fault"`
					Retryable bool           `json:"retryable"`
					Message   string         `json:"human_message"`
					Detail    map[string]any `json:"detail"`
				} `json:"error"`
			}
			if e := json.Unmarshal(w.Body.Bytes(), &body); e != nil {
				t.Fatalf("%s: %v %s", row.distinction, e, w.Body.String())
			}
			got := body.Error
			if w.Code != row.status || got.Code != row.code || got.Fault != row.fault || got.Retryable != row.retryable || got.Message != row.message || got.Detail["reason"] != row.reason {
				t.Errorf("%s: status=%d body=%s", row.distinction, w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), "fixture-wrapped-cause") || strings.Contains(w.Body.String(), "192.0.2.10") {
				t.Errorf("%s: body carries the error text: %s", row.distinction, w.Body.String())
			}
			answer := fmt.Sprintf("%d %s %v %v", w.Code, got.Code, got.Retryable, got.Detail["reason"])
			if other, dup := seen[answer]; dup {
				t.Errorf("%s and %s get the same answer %s", other, row.distinction, answer)
			}
			seen[answer] = row.distinction
		}
	})
}

// @spec api-remediation
// @ac AC-24
// A preview whose deadline expires has an answer of its own: 504
// remediation.plan_timeout, fault external, not retryable, under the fixed
// message, with detail.reason timeout, read_kind preview and coverage
// unavailable, and no error text.
func TestProtectedPlanTimeout(t *testing.T) {
	t.Run("api-remediation/AC-24", func(t *testing.T) {
		w := httptest.NewRecorder()
		writePlanFailure(w, fmt.Errorf("preview: %w: fixture-wrapped-cause 192.0.2.10:22", context.DeadlineExceeded))
		var body struct {
			Error struct {
				Code      string         `json:"code"`
				Fault     string         `json:"fault"`
				Retryable bool           `json:"retryable"`
				Message   string         `json:"human_message"`
				Detail    map[string]any `json:"detail"`
			} `json:"error"`
		}
		if e := json.Unmarshal(w.Body.Bytes(), &body); e != nil {
			t.Fatal(e, w.Body.String())
		}
		got := body.Error
		if w.Code != 504 || got.Code != "remediation.plan_timeout" || got.Fault != "external" || got.Retryable || got.Message != "the original preview deadline expired" ||
			got.Detail["reason"] != "timeout" || got.Detail["read_kind"] != "preview" || got.Detail["coverage"] != "unavailable" || len(got.Detail) != 3 {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), "fixture-wrapped-cause") || strings.Contains(w.Body.String(), "192.0.2.10") {
			t.Fatalf("body carries the error text: %s", w.Body.String())
		}
	})
}
