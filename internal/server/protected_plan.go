package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/kensa"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// writePlanFailure returns only closed categories. Wrapped causes and recovery
// identifiers remain inside the service, including for remediation:read users.
func writePlanFailure(w http.ResponseWriter, err error) {
	reason := "kensa_error"
	var failure *credprotect.AttemptFailure
	if errors.As(err, &failure) {
		reason = string(failure.Reason)
	} else {
		switch {
		case errors.Is(err, context.Canceled):
			reason = "canceled"
		case errors.Is(err, context.DeadlineExceeded):
			reason = "timeout"
		case errors.Is(err, credential.ErrNoCredential):
			reason = "no_credential"
		case errors.Is(err, kensa.ErrReadCorpusUnavailable):
			reason = "corpus_unavailable"
		case errors.Is(err, credprotect.ErrProcessUnavailable):
			reason = "protection_unavailable"
		case errors.Is(err, owssh.ErrUnsupportedInvocation), errors.Is(err, owssh.ErrManifest):
			reason = "policy_refused"
		case errors.Is(err, owssh.ErrNotRecorded):
			reason = "not_recorded"
		case errors.Is(err, owssh.ErrSudoPasswordRequired):
			reason = "sudo_password_required"
		case errors.Is(err, owssh.ErrSudoRefused):
			reason = "sudo_refused"
		case errors.Is(err, owssh.ErrExecutionNotEstablished):
			reason = "execution_not_established"
		case errors.Is(err, credprotect.ErrAccountSnapshotChanged):
			reason = "account_changed"
		}
	}
	// Keep an exhausted contention refusal distinct from an operation timeout.
	if reason == "transport" || reason == "canceled" {
		if errors.Is(err, context.Canceled) {
			reason = "canceled"
		} else if errors.Is(err, context.DeadlineExceeded) {
			reason = "timeout"
		}
	}
	status, code, fault, msg, retry := http.StatusBadGateway, "remediation.plan_failed", "external", "the host read did not establish a complete preview", false
	switch reason {
	case "blocked", "paused", "verifying", "not_verifying", "slot_busy", "cooldown", "allowance_used", "recovery_required", "no_profile", "account_changed", "unsupported_profile", "admission_expired", "policy_refused", "canceled", "host_key_refused", "method_not_offered", "invalid_key", "weak_key":
		status, code, fault, msg = http.StatusConflict, "remediation.plan_refused", "policy", "the protected preview was refused; review the reported reason"
		retry = reason == "slot_busy" || reason == "cooldown"
	case "protection_unavailable", "no_credential", "corpus_unavailable", "not_recorded", "local_decrypt_failed":
		status, code, fault, msg = http.StatusServiceUnavailable, "remediation.plan_unavailable", "server", "the dependencies needed for a protected preview are unavailable"
	case "timeout":
		status, code, msg = http.StatusGatewayTimeout, "remediation.plan_timeout", "the original preview deadline expired"
	case "sudo_password_required":
		msg = "sudo on the host needs a password, and OpenWatch sends none. Give OpenWatch's account passwordless sudo, or log in as root with an SSH key, then confirm on the host with: sudo -n true"
	case "sudo_refused":
		msg = "sudo on the host refused OpenWatch's account without a password. Give the account passwordless sudo, or log in as root with an SSH key, then confirm on the host with: sudo -n true"
	case "transport", "auth_unsuccessful", "execution_not_established", "kensa_error":
	default:
		reason = "kensa_error"
	}
	writeErrorDetail(w, status, code, fault, msg, retry, map[string]any{"reason": reason, "read_kind": "preview", "coverage": "unavailable"})
}
