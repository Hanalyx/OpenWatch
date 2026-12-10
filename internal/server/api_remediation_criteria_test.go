// @spec api-remediation
//
// Endpoint criteria added by the v1.9.0 concrete backfill (DSN-gated). Each
// test exercises a clause the earlier endpoint tests did not reach.
//
//	AC-05  TestAPI_Remediation_AnonymousAndReviewRBAC
//	AC-06  TestAPI_Remediation_DryRunIsNotImplemented
//	AC-12  TestAPI_Remediation_StepsEndpointReturnsTheJournal
//	AC-13  TestAPI_Remediation_PlanIsLiveAndFailsHonestly
//	AC-15  TestAPI_Remediation_PlanSummariesAreNeverStored
//	AC-17  TestAPI_Remediation_ActHandlersSignTheCaller
package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/kensa"
)

// apiErrCode decodes the error envelope's code.
func apiErrCode(t *testing.T, resp *http.Response) string {
	t.Helper()
	var env struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&env); err != nil {
		t.Fatalf("decode error envelope: %v", err)
	}
	return env.Error.Code
}

// anonymousDo sends a request with no session cookie and no bearer token.
func anonymousDo(t *testing.T, method, url string) int {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	resp := doReq(t, req)
	resp.Body.Close()
	return resp.StatusCode
}

func countRemediationRows(t *testing.T, pool *pgxpool.Pool, query string, args ...any) int {
	t.Helper()
	var n int
	if err := pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatalf("count rows: %v", err)
	}
	return n
}

// @ac AC-05
// AC-05: anonymous callers are rejected on every remediation endpoint, :reject
// requires remediation:approve and keeps separation of duties, and an unknown
// host_id is refused before any remediation row is written.
func TestAPI_Remediation_AnonymousAndReviewRBAC(t *testing.T) {
	t.Run("api-remediation/AC-05", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		hostID := seedHostForIntel(t, pool)
		base := url + "/api/v1/remediation/requests"
		pendID := seedPendingRemediation(t, pool, hostID, roleUserIDs[auth.RoleOpsLead], "rule-anon")
		one := base + "/" + pendID.String()

		for _, c := range []struct{ name, method, url string }{
			{"list", "GET", base},
			{"request", "POST", base},
			{"get", "GET", one},
			{"steps", "GET", one + "/steps"},
			{"plan", "GET", one + "/plan"},
			{"approve", "POST", one + ":approve"},
			{"reject", "POST", one + ":reject"},
			{"dry_run", "POST", one + ":dry-run"},
			{"execute", "POST", one + ":execute"},
			{"rollback", "POST", one + ":rollback"},
		} {
			if got := anonymousDo(t, c.method, c.url); got != http.StatusUnauthorized {
				t.Errorf("anonymous %s = %d, want 401", c.name, got)
			}
		}

		// :reject. ops_lead holds remediation:request but not
		// remediation:approve.
		or := doReq(t, asRole(t, "POST", one+":reject", auth.RoleOpsLead, map[string]any{"note": "no"}))
		or.Body.Close()
		if or.StatusCode != http.StatusForbidden {
			t.Errorf("ops_lead reject = %d, want 403", or.StatusCode)
		}
		// The requester cannot reject their own request.
		selfID := seedPendingRemediation(t, pool, hostID, roleUserIDs[auth.RoleSecurityAdmin], "rule-self-reject")
		sr := doReq(t, asRole(t, "POST", base+"/"+selfID.String()+":reject", auth.RoleSecurityAdmin, map[string]any{}))
		if sr.StatusCode != http.StatusConflict {
			t.Errorf("self reject = %d, want 409", sr.StatusCode)
		} else if code := apiErrCode(t, sr); code != "remediation.self_review" {
			t.Errorf("self reject code = %q, want remediation.self_review", code)
		}
		sr.Body.Close()
		// A different reviewer with remediation:approve rejects.
		ok := doReq(t, asRole(t, "POST", one+":reject", auth.RoleSecurityAdmin, map[string]any{"note": "no"}))
		var rejected apiRem
		_ = json.NewDecoder(ok.Body).Decode(&rejected)
		ok.Body.Close()
		if ok.StatusCode != http.StatusOK || rejected.Status != "rejected" {
			t.Errorf("security_admin reject = (%d, %q), want (200, rejected)", ok.StatusCode, rejected.Status)
		}

		// Unknown host: 404 hosts.not_found and no remediation row.
		before := countRemediationRows(t, pool, `SELECT count(*) FROM remediation_requests`)
		gr := doReq(t, asRole(t, "POST", base, auth.RoleOpsLead,
			map[string]any{"host_id": uuid.Must(uuid.NewV7()).String(), "rule_id": "r"}))
		if gr.StatusCode != http.StatusNotFound {
			t.Errorf("unknown-host request = %d, want 404", gr.StatusCode)
		} else if code := apiErrCode(t, gr); code != "hosts.not_found" {
			t.Errorf("unknown-host code = %q, want hosts.not_found", code)
		}
		gr.Body.Close()
		if after := countRemediationRows(t, pool, `SELECT count(*) FROM remediation_requests`); after != before {
			t.Errorf("unknown-host request wrote %d remediation rows, want 0", after-before)
		}
	})
}

// @ac AC-06
// AC-06: :dry-run is unbuilt. A holder of remediation:execute gets 501, never
// a license 402.
func TestAPI_Remediation_DryRunIsNotImplemented(t *testing.T) {
	t.Run("api-remediation/AC-06", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		hostID := seedHostForIntel(t, pool)
		id := seedRemediationInStatus(t, pool, hostID, roleUserIDs[auth.RoleOpsLead], "rule-dry", "approved")
		resp := doReq(t, asRole(t, "POST", url+"/api/v1/remediation/requests/"+id.String()+":dry-run",
			auth.RoleSecurityAdmin, map[string]any{}))
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusNotImplemented {
			t.Fatalf("dry-run = %d, want 501", resp.StatusCode)
		}
		if code := apiErrCode(t, resp); code != "remediation.not_implemented" {
			t.Errorf("dry-run code = %q, want remediation.not_implemented", code)
		}
		// Without remediation:execute it is the permission that refuses.
		vr := doReq(t, asRole(t, "POST", url+"/api/v1/remediation/requests/"+id.String()+":dry-run",
			auth.RoleViewer, map[string]any{}))
		vr.Body.Close()
		if vr.StatusCode != http.StatusForbidden {
			t.Errorf("viewer dry-run = %d, want 403", vr.StatusCode)
		}
	})
}

// @ac AC-12
// AC-12: the steps endpoint returns the journal Kensa wrote: each phase's
// detail and flags, and the captured pre-states verbatim.
func TestAPI_Remediation_StepsEndpointReturnsTheJournal(t *testing.T) {
	t.Run("api-remediation/AC-12", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		hostID := seedHostForIntel(t, pool)
		reqID := seedRemediationInStatus(t, pool, hostID, roleUserIDs[auth.RoleOpsLead], "rule-journal", "reverted")
		steps := `[` +
			`{"index":0,"mechanism":"config_set","detail":"captured /etc/login.defs PASS_MAX_DAYS 99999","success":true,"capturable":true,"staged":false,"stranded":false},` +
			`{"index":1,"mechanism":"config_set","detail":"validate failed: PASS_MAX_DAYS still 99999 after apply","success":false,"capturable":true,"staged":false,"stranded":false},` +
			`{"index":2,"mechanism":"service_enabled","detail":"auditd immutable (enabled 2); persisted, reboot required","success":true,"capturable":false,"staged":true,"stranded":true}]`
		pre := `[{"index":0,"mechanism":"config_set","capturable":true,"data":{"line":"PASS_MAX_DAYS 99999"},"summary":"PASS_MAX_DAYS was 99999"},` +
			`{"index":2,"mechanism":"service_enabled","capturable":false}]`
		if _, err := pool.Exec(context.Background(), `
			INSERT INTO remediation_transactions
				(id, request_id, ordinal, rule_id, kensa_txn_id, phase_result, evidence,
				 steps, pre_state, mechanism, dry_run, applied_at)
			VALUES ($1,$2,0,'rule-journal',$3,'reverted','{}'::jsonb,$4::jsonb,$5::jsonb,'config_set',false,now())`,
			uuid.Must(uuid.NewV7()), reqID, uuid.Must(uuid.NewV7()).String(), steps, pre); err != nil {
			t.Fatalf("seed journal row: %v", err)
		}

		resp := doReq(t, asRole(t, "GET", url+"/api/v1/remediation/requests/"+reqID.String()+"/steps", auth.RoleViewer, nil))
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("steps = %d, want 200", resp.StatusCode)
		}
		var body struct {
			Steps []struct {
				PhaseResult string `json:"phase_result"`
				Mechanism   string `json:"mechanism"`
				Phases      []struct {
					Index      int    `json:"index"`
					Detail     string `json:"detail"`
					Success    bool   `json:"success"`
					Capturable bool   `json:"capturable"`
					Staged     bool   `json:"staged"`
					Stranded   bool   `json:"stranded"`
				} `json:"phases"`
				PreState []struct {
					Index      int            `json:"index"`
					Capturable bool           `json:"capturable"`
					Data       map[string]any `json:"data"`
				} `json:"pre_state"`
			} `json:"steps"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode steps: %v", err)
		}
		if len(body.Steps) != 1 {
			t.Fatalf("journal rows = %d, want 1", len(body.Steps))
		}
		s := body.Steps[0]
		if s.PhaseResult != "reverted" || s.Mechanism != "config_set" {
			t.Errorf("row = (%q, %q), want (reverted, config_set)", s.PhaseResult, s.Mechanism)
		}
		if len(s.Phases) != 3 {
			t.Fatalf("phases = %d, want 3", len(s.Phases))
		}
		if s.Phases[1].Detail != "validate failed: PASS_MAX_DAYS still 99999 after apply" || s.Phases[1].Success {
			t.Error("the failing phase's detail or success flag did not survive the endpoint")
		}
		if p := s.Phases[2]; !p.Staged || !p.Stranded || p.Capturable {
			t.Errorf("phase 2 flags = staged %v stranded %v capturable %v, want true true false", p.Staged, p.Stranded, p.Capturable)
		}
		if len(s.PreState) != 2 {
			t.Fatalf("pre-states = %d, want 2", len(s.PreState))
		}
		if s.PreState[0].Data["line"] != "PASS_MAX_DAYS 99999" {
			t.Error("pre-state data was not returned verbatim")
		}
		if s.PreState[1].Capturable || len(s.PreState[1].Data) != 0 {
			t.Error("a non-capturable pre-state must come back as an empty marker")
		}
	})
}

// stubPlan returns plans in sequence and counts calls, so a test can tell a
// live call from a remembered one.
type stubPlan struct {
	calls atomic.Int64
	plans []*kensa.RemediationPlan
}

func (s *stubPlan) fn(_ context.Context, _ uuid.UUID, _ string) (*kensa.RemediationPlan, kensa.FailureReason, error) {
	n := s.calls.Add(1)
	return s.plans[int(n-1)%len(s.plans)], "", nil
}

func samplePlan(ruleID, stepSummary string) *kensa.RemediationPlan {
	return &kensa.RemediationPlan{
		RuleID: ruleID,
		Steps: []kensa.PlanStep{
			{Index: 0, Mechanism: "config_set", Summary: stepSummary, Capturable: true},
			{Index: 1, Mechanism: "command_exec", Summary: "reload sshd", Capturable: false},
		},
		Checks:                  []kensa.PlanCheck{{Name: "sshd_config", Summary: "PermitRootLogin is no"}},
		Undo:                    []kensa.PlanUndo{{Index: 0, Mechanism: "config_set", Summary: "restore PermitRootLogin yes"}},
		CanUndo:                 1,
		Transactional:           true,
		ControlChannelSensitive: true,
		Before:                  []kensa.PlanCapture{{Index: 0, Mechanism: "config_set", Summary: "PermitRootLogin was yes"}},
	}
}

type apiPlan struct {
	RuleID                  string `json:"rule_id"`
	ReversibleSteps         int    `json:"reversible_steps"`
	Transactional           bool   `json:"transactional"`
	ControlChannelSensitive bool   `json:"control_channel_sensitive"`
	Steps                   []struct {
		Index      int    `json:"index"`
		Mechanism  string `json:"mechanism"`
		Summary    string `json:"summary"`
		Capturable *bool  `json:"capturable"`
	} `json:"steps"`
	Checks []struct {
		Name    string `json:"name"`
		Summary string `json:"summary"`
	} `json:"checks"`
	Undo []struct {
		Summary string `json:"summary"`
	} `json:"undo"`
	Before []struct {
		Summary string `json:"summary"`
	} `json:"before"`
}

func getPlan(t *testing.T, url string, id uuid.UUID) (*http.Response, apiPlan) {
	t.Helper()
	resp := doReq(t, asRole(t, "GET", url+"/api/v1/remediation/requests/"+id.String()+"/plan", auth.RoleViewer, nil))
	var p apiPlan
	if resp.StatusCode == http.StatusOK {
		if err := json.NewDecoder(resp.Body).Decode(&p); err != nil {
			t.Fatalf("decode plan: %v", err)
		}
	}
	return resp, p
}

// @ac AC-13
// AC-13: the plan endpoint is live and fails honestly. Kensa's step, check
// and undo summaries pass through verbatim with the reversible-step count and
// the control-channel flag; every call reaches the engine; a missing plan
// closure is 503, never an empty plan; a planning failure is 502 naming it.
func TestAPI_Remediation_PlanIsLiveAndFailsHonestly(t *testing.T) {
	t.Run("api-remediation/AC-13", func(t *testing.T) {
		url, pool, srv := freshAPIServerWithHandles(t)
		hostID := seedHostForIntel(t, pool)
		id := seedRemediationInStatus(t, pool, hostID, roleUserIDs[auth.RoleOpsLead], "sshd-permit-root-no", "approved")

		// No plan closure: 503 remediation.plan_unavailable.
		resp, _ := getPlan(t, url, id)
		if resp.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("plan without a closure = %d, want 503", resp.StatusCode)
		} else if code := apiErrCode(t, resp); code != "remediation.plan_unavailable" {
			t.Errorf("plan without a closure code = %q, want remediation.plan_unavailable", code)
		}
		resp.Body.Close()

		stub := &stubPlan{plans: []*kensa.RemediationPlan{
			samplePlan("sshd-permit-root-no", "set PermitRootLogin no"),
			samplePlan("sshd-permit-root-no", "set PermitRootLogin no (second read)"),
		}}
		srv.WithRemediationPlan(stub.fn)

		resp, p := getPlan(t, url, id)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("plan = %d, want 200", resp.StatusCode)
		}
		if p.RuleID != "sshd-permit-root-no" || p.ReversibleSteps != 1 || !p.Transactional || !p.ControlChannelSensitive {
			t.Errorf("plan header = (%q, reversible %d, transactional %v, control-channel %v), want (sshd-permit-root-no, 1, true, true)",
				p.RuleID, p.ReversibleSteps, p.Transactional, p.ControlChannelSensitive)
		}
		if len(p.Steps) != 2 || p.Steps[0].Summary != "set PermitRootLogin no" || p.Steps[1].Summary != "reload sshd" ||
			p.Steps[0].Capturable == nil || !*p.Steps[0].Capturable || p.Steps[1].Capturable == nil || *p.Steps[1].Capturable {
			t.Error("step summaries or capturable flags were not passed through verbatim")
		}
		if len(p.Checks) != 1 || p.Checks[0].Name != "sshd_config" || p.Checks[0].Summary != "PermitRootLogin is no" {
			t.Error("the validator summary was not passed through verbatim")
		}
		if len(p.Undo) != 1 || p.Undo[0].Summary != "restore PermitRootLogin yes" {
			t.Error("the rollback summary was not passed through verbatim")
		}

		// Live: the second read reaches the engine again and shows its answer.
		resp, p2 := getPlan(t, url, id)
		resp.Body.Close()
		if stub.calls.Load() != 2 {
			t.Errorf("plan engine calls = %d, want 2; the plan is being remembered", stub.calls.Load())
		}
		if len(p2.Steps) == 0 || p2.Steps[0].Summary != "set PermitRootLogin no (second read)" {
			t.Error("the second plan read did not return the engine's second answer")
		}

		// A planning failure is the host's, named.
		srv.WithRemediationPlan(func(context.Context, uuid.UUID, string) (*kensa.RemediationPlan, kensa.FailureReason, error) {
			return nil, kensa.ReasonTimeout, errors.New("dial timeout")
		})
		resp, _ = getPlan(t, url, id)
		if resp.StatusCode != http.StatusBadGateway {
			t.Errorf("planning failure = %d, want 502", resp.StatusCode)
		} else {
			var env struct {
				Error struct {
					Code         string `json:"code"`
					HumanMessage string `json:"human_message"`
				} `json:"error"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&env)
			if env.Error.Code != "remediation.plan_failed" ||
				env.Error.HumanMessage != "planning timed out reaching the host, so its current state is unknown" {
				t.Error("a timed-out plan must be 502 remediation.plan_failed with the timeout sentence")
			}
		}
		resp.Body.Close()
	})
}

// @ac AC-15
// AC-15: plan previews carry Kensa's live capture summaries and never store
// them. A plan read writes no journal row.
func TestAPI_Remediation_PlanSummariesAreNeverStored(t *testing.T) {
	t.Run("api-remediation/AC-15", func(t *testing.T) {
		url, pool, srv := freshAPIServerWithHandles(t)
		hostID := seedHostForIntel(t, pool)
		id := seedRemediationInStatus(t, pool, hostID, roleUserIDs[auth.RoleOpsLead], "sshd-permit-root-no", "approved")
		stub := &stubPlan{plans: []*kensa.RemediationPlan{samplePlan("sshd-permit-root-no", "set PermitRootLogin no")}}
		srv.WithRemediationPlan(stub.fn)

		before := countRemediationRows(t, pool, `SELECT count(*) FROM remediation_transactions`)
		resp, p := getPlan(t, url, id)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("plan = %d, want 200", resp.StatusCode)
		}
		if len(p.Before) != 1 || p.Before[0].Summary != "PermitRootLogin was yes" {
			t.Error("the plan's capture summary was not returned as Kensa rendered it")
		}
		if after := countRemediationRows(t, pool, `SELECT count(*) FROM remediation_transactions`); after != before {
			t.Errorf("a plan read wrote %d journal rows, want 0", after-before)
		}
	})
}

// @ac AC-17
// AC-17: both act handlers put the calling user's id in the signed job.
func TestAPI_Remediation_ActHandlersSignTheCaller(t *testing.T) {
	t.Run("api-remediation/AC-17", func(t *testing.T) {
		url, pool := freshAPIServer(t)
		hostID := seedHostForIntel(t, pool)
		base := url + "/api/v1/remediation/requests/"
		caller := roleUserIDs[auth.RoleSecurityAdmin].String()

		approved := seedRemediationInStatus(t, pool, hostID, roleUserIDs[auth.RoleOpsLead], "rule-exec-actor", "approved")
		ex := doReq(t, asRole(t, "POST", base+approved.String()+":execute", auth.RoleSecurityAdmin, map[string]any{}))
		ex.Body.Close()
		if ex.StatusCode != http.StatusAccepted {
			t.Fatalf("execute = %d, want 202", ex.StatusCode)
		}
		if got := queuedRemediationActor(t, pool); got != caller {
			t.Error("the execute job does not carry the calling user's id")
		}

		executed := seedRemediationInStatus(t, pool, hostID, roleUserIDs[auth.RoleOpsLead], "rule-rb-actor", "executed")
		rb := doReq(t, asRole(t, "POST", base+executed.String()+":rollback", auth.RoleSecurityAdmin, map[string]any{}))
		rb.Body.Close()
		if rb.StatusCode != http.StatusAccepted {
			t.Fatalf("rollback = %d, want 202", rb.StatusCode)
		}
		var action, actor string
		if err := pool.QueryRow(context.Background(),
			`SELECT payload->>'action', coalesce(payload->>'actor_id', '') FROM job_queue
			  WHERE job_type = 'remediation' ORDER BY created_at DESC LIMIT 1`).Scan(&action, &actor); err != nil {
			t.Fatalf("read rollback job: %v", err)
		}
		if action != "rollback" || actor != caller {
			t.Error("the rollback job does not carry the calling user's id")
		}
	})
}
