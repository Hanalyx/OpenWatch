package remediation

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// MutationSummary contains closed diagnostics only. A nil legacy value means
// unknown evidence; it never attests successful protected execution.
type MutationSummary struct {
	Version           int    `json:"version"`
	Kind              string `json:"kind"`
	Disposition       string `json:"disposition"`
	Reason            string `json:"reason"`
	OriginDisposition string `json:"origin_disposition"`
	Progress          string `json:"progress"`
	Unresolved        bool   `json:"unresolved"`
}

func parseMutationSummary(raw []byte) (*MutationSummary, error) {
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return nil, nil
	}
	var result MutationSummary
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(&result); e != nil {
		return nil, errors.New("remediation: invalid protected summary")
	}
	if d.Decode(new(any)) != io.EOF || result.Version != 1 || !summaryMember(result.Kind, "apply", "rollback") || !summaryMember(result.Disposition, "queued", "in_progress", "completed", "not_started", "failed", "progress_unknown", "recording_unknown", "not_recorded", "restored", "rollback_failed", "stale_origin") || !summaryMember(result.OriginDisposition, "not_applicable", "current", "account_changed", "endpoint_changed") || !summaryMember(result.Progress, "not_started", "reported", "unknown") || !summaryMember(result.Reason, "", "not_started", "progress_unknown", "recording_unknown", "not_recorded", "guard_lost", "canceled", "timeout", "unavailable", "engine_failed", "payload_invalid", "endpoint_changed", "blocked", "paused", "verifying", "not_verifying", "slot_busy", "cooldown", "allowance_used", "recovery_required", "no_profile", "account_changed", "protection_unavailable", "host_key_refused", "transport", "auth_unsuccessful", "unsupported_profile", "method_not_offered", "local_decrypt_failed", "invalid_key", "weak_key", "execution_not_established", "sudo_password_required", "sudo_refused", "admission_expired", "policy_refused") {
		return nil, errors.New("remediation: invalid protected summary")
	}
	return &result, nil
}
func summaryMember(value string, allowed ...string) bool {
	for _, v := range allowed {
		if v == value {
			return true
		}
	}
	return false
}

// Pending work must not expose the preceding apply receipt as rollback success.
// This expression uses only existing action/entry identity, never host state or
// native evidence. Terminal values come from the committed request projection.
func mutationSummarySQL(alias string) string {
	return `COALESCE((SELECT jsonb_build_object('version',1,'kind',a.kind,'disposition',CASE WHEN EXISTS(SELECT 1 FROM mutation_entries en WHERE en.action_id=a.id) THEN 'in_progress' ELSE 'queued' END,'reason','','origin_disposition','not_applicable','progress',CASE WHEN EXISTS(SELECT 1 FROM mutation_entries en WHERE en.action_id=a.id) THEN 'unknown' ELSE 'not_started' END,'unresolved',EXISTS(SELECT 1 FROM mutation_entries en WHERE en.action_id=a.id)) FROM mutation_actions a WHERE a.request_id=` + alias + `.id AND NOT EXISTS(SELECT 1 FROM mutation_receipts mr WHERE mr.action_id=a.id) ORDER BY a.created_at DESC,a.id DESC LIMIT 1),` + alias + `.protected_mutation)`
}
