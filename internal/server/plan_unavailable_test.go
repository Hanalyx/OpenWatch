// @spec api-remediation

package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/kensa"
)

// livePlan stands in for Kensa's live preview: one capturable step, one
// check, one undo step.
func livePlan(calls *int) kensa.PlanFunc {
	return func(ctx context.Context, hostID uuid.UUID, ruleID string) (*kensa.RemediationPlan, kensa.FailureReason, error) {
		*calls++
		return &kensa.RemediationPlan{
			PlanID: uuid.Must(uuid.NewV7()), RuleID: ruleID,
			Steps:         []kensa.PlanStep{{Index: 0, Mechanism: "file_permissions", Summary: "chmod 0644 /etc/group-", Capturable: true}},
			Checks:        []kensa.PlanCheck{{Name: "post-apply-recheck", Summary: "rule check passes"}},
			Undo:          []kensa.PlanUndo{{Index: 0, Mechanism: "file_permissions", Summary: "restore mode 0600"}},
			CanUndo:       1,
			Transactional: true,
			CapturedAt:    time.Now().UTC(),
		}, "", nil
	}
}

// planResponse is the decoded response, kept as raw JSON fields so the test
// can check each declared field's JSON type. Failure messages name fields
// and types, never values the server sent.
type planResponse struct {
	status int
	fields map[string]json.RawMessage
	err    map[string]json.RawMessage
}

func getPlanAs(t *testing.T, url string, id uuid.UUID) planResponse {
	t.Helper()
	resp := doReq(t, asRole(t, "GET", url+"/api/v1/remediation/requests/"+id.String()+"/plan", auth.RoleViewer, nil))
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	out := planResponse{status: resp.StatusCode}
	if err := json.Unmarshal(body, &out.fields); err != nil {
		t.Fatalf("plan response (status %d) is not a JSON object", resp.StatusCode)
	}
	if raw, ok := out.fields["error"]; ok {
		_ = json.Unmarshal(raw, &out.err)
	}
	return out
}

func rawJSONType(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "absent"
	}
	switch raw[0] {
	case '"':
		return "string"
	case '{':
		return "object"
	case '[':
		return "array"
	case 't', 'f':
		return "boolean"
	case 'n':
		return "null"
	}
	return "number"
}

// wantField checks a field's JSON type and, when want is not nil, its value.
func wantField(t *testing.T, fields map[string]json.RawMessage, name, typ string, want any) {
	t.Helper()
	raw := fields[name]
	if got := rawJSONType(raw); got != typ {
		t.Errorf("field %s has JSON type %s, want %s", name, got, typ)
		return
	}
	if want == nil {
		return
	}
	var got any
	_ = json.Unmarshal(raw, &got)
	wb, _ := json.Marshal(want)
	gb, _ := json.Marshal(got)
	if string(wb) != string(gb) {
		t.Errorf("field %s does not hold the promised value", name)
	}
}

// wantError checks an ErrorEnvelope's required fields and promised values.
func wantError(t *testing.T, r planResponse, status int, code, fault string, retryable bool, message string) {
	t.Helper()
	if r.status != status {
		t.Errorf("status %d, want %d", r.status, status)
	}
	wantField(t, r.fields, "error", "object", nil)
	wantField(t, r.err, "code", "string", code)
	wantField(t, r.err, "fault", "string", fault)
	wantField(t, r.err, "retryable", "boolean", retryable)
	wantField(t, r.err, "human_message", "string", message)
}

func planFixture(t *testing.T) (string, uuid.UUID, *Server) {
	t.Helper()
	url, pool, srv := freshAPIServerWithHandles(t)
	hostID := seedHostForIntel(t, pool)
	id := seedPendingRemediation(t, pool, hostID, roleUserIDs[auth.RoleOpsLead], "etc-group-backup-permissions")
	return url, id, srv
}

// hostPreview stands in for Kensa's live preview of one host: what it
// returns changes when the host does, so a cached or stale plan shows.
type hostPreview struct {
	step, check, undo string
	calls             int
}

func (h *hostPreview) plan() kensa.PlanFunc {
	return func(ctx context.Context, hostID uuid.UUID, ruleID string) (*kensa.RemediationPlan, kensa.FailureReason, error) {
		h.calls++
		return &kensa.RemediationPlan{
			PlanID: uuid.Must(uuid.NewV7()), RuleID: ruleID,
			Steps:         []kensa.PlanStep{{Index: 0, Mechanism: "file_permissions", Summary: h.step, Capturable: true}},
			Checks:        []kensa.PlanCheck{{Name: "post-apply-recheck", Summary: h.check}},
			Undo:          []kensa.PlanUndo{{Index: 0, Mechanism: "file_permissions", Summary: h.undo}},
			CanUndo:       1,
			Transactional: true,
			CapturedAt:    time.Now().UTC(),
		}, "", nil
	}
}

// entry decodes the one entry of a plan array field.
func entry(t *testing.T, fields map[string]json.RawMessage, name string) map[string]json.RawMessage {
	t.Helper()
	var a []map[string]json.RawMessage
	_ = json.Unmarshal(fields[name], &a)
	if len(a) != 1 {
		t.Fatalf("%s has %d entries, want 1", name, len(a))
	}
	return a[0]
}

// @ac AC-13
// getRemediationPlan returns Kensa's live plan: each request previews the
// host afresh, and the response carries the step, check and undo summaries
// that preview returned.
func TestAPI_RemediationPlan_Live(t *testing.T) {
	t.Run("api-remediation/AC-13", func(t *testing.T) {
		url, id, srv := planFixture(t)
		host := &hostPreview{
			step:  "set /etc/group- to mode 0644 (first preview)",
			check: "/etc/group- has mode 0644 (first preview)",
			undo:  "restore /etc/group- to mode 0600 (first preview)",
		}
		srv.WithRemediationPlan(host.plan())
		var planIDs []string
		for i, want := range []hostPreview{
			*host,
			{step: "set /etc/group- to mode 0644 (second preview)", check: "/etc/group- has mode 0644 (second preview)", undo: "restore /etc/group- to mode 0640 (second preview)"},
		} {
			host.step, host.check, host.undo = want.step, want.check, want.undo
			r := getPlanAs(t, url, id)
			if r.status != http.StatusOK {
				t.Fatalf("request %d: status %d, want 200", i+1, r.status)
			}
			wantField(t, r.fields, "rule_id", "string", "etc-group-backup-permissions")
			wantField(t, r.fields, "plan_id", "string", nil)
			wantField(t, r.fields, "transactional", "boolean", true)
			wantField(t, r.fields, "control_channel_sensitive", "boolean", false)
			wantField(t, r.fields, "reversible_steps", "number", 1)
			step := entry(t, r.fields, "steps")
			wantField(t, step, "index", "number", 0)
			wantField(t, step, "mechanism", "string", "file_permissions")
			wantField(t, step, "summary", "string", want.step)
			wantField(t, step, "capturable", "boolean", true)
			check := entry(t, r.fields, "checks")
			wantField(t, check, "name", "string", "post-apply-recheck")
			wantField(t, check, "summary", "string", want.check)
			undo := entry(t, r.fields, "undo")
			wantField(t, undo, "index", "number", 0)
			wantField(t, undo, "mechanism", "string", "file_permissions")
			wantField(t, undo, "summary", "string", want.undo)
			var pid string
			_ = json.Unmarshal(r.fields["plan_id"], &pid)
			planIDs = append(planIDs, pid)
		}
		if host.calls != 2 {
			t.Errorf("Kensa preview ran %d times for two requests, want 2 (live, uncached)", host.calls)
		}
		if planIDs[0] == planIDs[1] {
			t.Error("both responses carry the same plan_id; the second is not a fresh preview")
		}
	})
}

// @ac AC-22
// Without the rule corpus, getRemediationPlan returns 503 naming the corpus.
func TestAPI_RemediationPlan_CorpusNotLoaded(t *testing.T) {
	t.Run("api-remediation/AC-22", func(t *testing.T) {
		url, id, srv := planFixture(t)
		srv.WithRemediationPlan(nil).WithRemediationPlanUnavailable(kensa.RuleCorpusUnavailable)
		wantError(t, getPlanAs(t, url, id), http.StatusServiceUnavailable,
			"remediation.plan_unavailable", "server", false,
			"planning needs the Kensa rule corpus, which is not loaded on this server")
	})
}

// @ac AC-23
// When the Kensa engine did not start, getRemediationPlan returns 503 naming
// the engine, not the corpus.
func TestAPI_RemediationPlan_EngineNotStarted(t *testing.T) {
	t.Run("api-remediation/AC-23", func(t *testing.T) {
		url, id, srv := planFixture(t)
		srv.WithRemediationPlan(nil).WithRemediationPlanUnavailable(kensa.EngineUnavailable)
		wantError(t, getPlanAs(t, url, id), http.StatusServiceUnavailable,
			"remediation.plan_unavailable", "server", false,
			"planning needs the Kensa engine, which could not start on this server")
	})
}

// @ac AC-24
// When planning times out reaching the host, getRemediationPlan returns 502
// and says so.
func TestAPI_RemediationPlan_HostTimeout(t *testing.T) {
	t.Run("api-remediation/AC-24", func(t *testing.T) {
		url, id, srv := planFixture(t)
		srv.WithRemediationPlan(func(ctx context.Context, h uuid.UUID, r string) (*kensa.RemediationPlan, kensa.FailureReason, error) {
			return nil, kensa.ReasonTimeout, errors.New("dial tcp 192.0.2.10:22: i/o timeout")
		})
		wantError(t, getPlanAs(t, url, id), http.StatusBadGateway,
			"remediation.plan_failed", "server", true,
			"planning timed out reaching the host, so its current state is unknown")
	})
}
