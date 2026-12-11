package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// protectedPlanFixture is a protected plan endpoint whose preview really
// reaches a loopback SSH host, so every read establishes its execution. Its
// plan function runs the real preview first and then returns what answer
// gives for that call, so the values an operator sees come from a known
// engine answer while the protected path, the recording and the projection
// are the production ones.
type protectedPlanFixture struct {
	client   *http.Client
	base     string
	pool     *pgxpool.Pool
	request  uuid.UUID
	calls    atomic.Int64
	commands atomic.Int64
}

const protectedPlanRule = "sysctl-net-ipv4-ip-forward"

func newProtectedPlanFixture(t *testing.T, answer func(call int64) (*kensa.RemediationPlan, kensa.FailureReason, error)) *protectedPlanFixture {
	t.Helper()
	return newProtectedPlanFixtureWithRules(t, "", answer)
}

// newProtectedPlanFixtureWithRules is newProtectedPlanFixture reading its rule
// corpus from rulesDir, or from the pinned Kensa module when rulesDir is "".
func newProtectedPlanFixtureWithRules(t *testing.T, rulesDir string, answer func(call int64) (*kensa.RemediationPlan, kensa.FailureReason, error)) *protectedPlanFixture {
	t.Helper()
	f := &protectedPlanFixture{}
	_, pool, server := freshAPIServerWithHandles(t)
	f.pool = pool
	host := seedHostForIntel(t, pool)
	f.request = seedPendingRemediation(t, pool, host, roleUserIDs[auth.RoleOpsLead], protectedPlanRule)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	peer := &gossh.Server{PasswordHandler: func(_ gossh.Context, password string) bool {
		return password == "fixture-plan-password" // pragma: allowlist secret
	}, Handler: func(s gossh.Session) {
		f.commands.Add(1)
		command := s.RawCommand()
		switch {
		case strings.Contains(command, "/usr/bin/id"):
			_, _ = io.WriteString(s, "0\n")
		case command == "sysctl -n 'net.ipv4.ip_forward'":
			_, _ = io.WriteString(s, "0\n")
		case strings.HasPrefix(command, "if [ -e '/etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf'"):
			_, _ = io.WriteString(s, "__KENSA_ABSENT__")
		default:
			t.Errorf("preview attempted mutation or unreviewed command: %q", command)
			_ = s.Exit(99)
			return
		}
		_ = s.Exit(0)
	}}
	joined := make(chan struct{})
	go func() { defer close(joined); _ = peer.Serve(listener) }()
	t.Cleanup(func() { _ = peer.Close(); _ = listener.Close(); <-joined })
	key, err := secretkey.Active()
	if err != nil {
		t.Fatal(err)
	}
	encrypted, err := key.Encrypt([]byte("fixture-plan-password"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(context.Background(), "UPDATE hosts SET ip_address='127.0.0.1',port=$2 WHERE id=$1", host, listener.Addr().(*net.TCPAddr).Port); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(context.Background(), `INSERT INTO credentials(id,scope,scope_id,name,username,auth_method,encrypted_password,created_by) VALUES($1,'host',$2,'plan','operator','password',$3,$4)`, uuid.New(), host, encrypted, roleUserIDs[auth.RoleOpsLead]); err != nil {
		t.Fatal(err)
	}
	if rulesDir == "" {
		lookup, stopLookup := context.WithTimeout(context.Background(), 10*time.Second)
		defer stopLookup()
		module, err := exec.CommandContext(lookup, "go", "list", "-m", "-f", "{{.Dir}}", "github.com/Hanalyx/kensa").Output()
		if err != nil {
			t.Fatal(err)
		}
		rulesDir = filepath.Join(strings.TrimSpace(string(module)), "rules")
	}
	process := server.handlers.protection
	deps := kensa.ReadDependencies{Process: process, Store: process.Observations(), KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: systemconfig.NewStore(pool, nil), RulesDir: rulesDir}
	reads, err := kensa.NewReadCoordinator(deps)
	if err != nil {
		t.Fatal(err)
	}
	_, preview, err := kensa.NewProductionReadFuncs(deps)
	if err != nil {
		t.Fatal(err)
	}
	server.WithProtectedRemediationPlan(reads, func(ctx context.Context, op *kensa.ReadOperation) (*kensa.RemediationPlan, kensa.FailureReason, error) {
		if _, reason, e := preview(ctx, op); e != nil {
			return nil, reason, e
		}
		return answer(f.calls.Add(1))
	})
	tlsServer := httptest.NewTLSServer(server.srv.Handler)
	t.Cleanup(tlsServer.Close)
	f.client, f.base = tlsServer.Client(), tlsServer.URL
	t.Cleanup(f.client.CloseIdleConnections)
	return f
}

// read returns the plan endpoint's status and its decoded JSON fields.
func (f *protectedPlanFixture) read(t *testing.T) (int, map[string]json.RawMessage, string) {
	t.Helper()
	response, err := f.client.Do(asRole(t, http.MethodGet, f.base+"/api/v1/remediation/requests/"+f.request.String()+"/plan", auth.RoleViewer, nil))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	raw, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err = json.Unmarshal(raw, &fields); err != nil {
		t.Fatalf("plan body is not a JSON object: %s", raw)
	}
	return response.StatusCode, fields, string(raw)
}

// planAnswer is one engine answer whose every operator-facing text names its
// call, so a cached, stale or substituted plan shows.
func planAnswer(call int64) *kensa.RemediationPlan {
	return &kensa.RemediationPlan{
		PlanID: uuid.Must(uuid.NewV7()),
		RuleID: protectedPlanRule,
		Steps: []kensa.PlanStep{
			{Index: 0, Mechanism: "config_set", Summary: fmt.Sprintf("set net.ipv4.ip_forward = 0 (preview %d)", call), Capturable: true},
			{Index: 1, Mechanism: "command_exec", Summary: fmt.Sprintf("sysctl --system (preview %d)", call), Capturable: false},
		},
		Checks:                  []kensa.PlanCheck{{Name: "sysctl_value", Summary: fmt.Sprintf("net.ipv4.ip_forward is 0 (preview %d)", call)}},
		Undo:                    []kensa.PlanUndo{{Index: 0, Mechanism: "config_set", Summary: fmt.Sprintf("remove /etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf (preview %d)", call)}},
		Before:                  []kensa.PlanCapture{{Index: 0, Mechanism: "config_set", Summary: fmt.Sprintf("/etc/sysctl.d/99-kensa_net.ipv4.ip_forward.conf was absent (preview %d)", call)}},
		CanUndo:                 1,
		Transactional:           true,
		ControlChannelSensitive: true,
	}
}

// field decodes one JSON field into v, failing on a missing field.
func field(t *testing.T, fields map[string]json.RawMessage, name string, v any) {
	t.Helper()
	raw, ok := fields[name]
	if !ok {
		t.Fatalf("plan lacks %q", name)
	}
	if err := json.Unmarshal(raw, v); err != nil {
		t.Fatalf("plan field %q: %v", name, err)
	}
}

// @spec api-remediation
// @ac AC-13
// The protected plan endpoint returns Kensa's live plan. Each read previews
// the host afresh (the engine is asked once per read and the second read
// returns its second answer, with a new plan_id), and the projection carries
// rule_id, the transactional, control-channel and reversible-step facts, and
// every step, check and undo with its summary verbatim. Ported from main's
// TestAPI_RemediationPlan_Live and TestAPI_Remediation_PlanIsLiveAndFailsHonestly,
// which ran on the removed unprotected plan seam.
func TestProtectedPlanIsLive(t *testing.T) {
	t.Run("api-remediation/AC-13", func(t *testing.T) {
		f := newProtectedPlanFixture(t, func(call int64) (*kensa.RemediationPlan, kensa.FailureReason, error) {
			return planAnswer(call), "", nil
		})
		var planIDs []string
		for call := int64(1); call <= 2; call++ {
			status, fields, raw := f.read(t)
			if status != http.StatusOK {
				t.Fatalf("read %d: status %d body %s", call, status, raw)
			}
			want := planAnswer(call)
			var rule, planID string
			var transactional, sensitive bool
			var reversible int
			field(t, fields, "rule_id", &rule)
			field(t, fields, "plan_id", &planID)
			field(t, fields, "transactional", &transactional)
			field(t, fields, "control_channel_sensitive", &sensitive)
			field(t, fields, "reversible_steps", &reversible)
			if rule != protectedPlanRule || planID == "" || !transactional || !sensitive || reversible != 1 {
				t.Errorf("read %d: rule=%q plan_id=%q transactional=%v control_channel_sensitive=%v reversible_steps=%d", call, rule, planID, transactional, sensitive, reversible)
			}
			planIDs = append(planIDs, planID)
			var steps []struct {
				Index      int    `json:"index"`
				Mechanism  string `json:"mechanism"`
				Summary    string `json:"summary"`
				Capturable *bool  `json:"capturable"`
			}
			field(t, fields, "steps", &steps)
			if len(steps) != 2 {
				t.Fatalf("read %d: %d steps, want 2", call, len(steps))
			}
			for i, s := range steps {
				w := want.Steps[i]
				if s.Index != w.Index || s.Mechanism != w.Mechanism || s.Summary != w.Summary || s.Capturable == nil || *s.Capturable != w.Capturable {
					t.Errorf("read %d step %d: %+v, want %+v", call, i, s, w)
				}
			}
			var checks []struct {
				Name    string `json:"name"`
				Summary string `json:"summary"`
			}
			field(t, fields, "checks", &checks)
			if len(checks) != 1 || checks[0].Name != want.Checks[0].Name || checks[0].Summary != want.Checks[0].Summary {
				t.Errorf("read %d checks: %+v", call, checks)
			}
			var undo []struct {
				Index     int    `json:"index"`
				Mechanism string `json:"mechanism"`
				Summary   string `json:"summary"`
			}
			field(t, fields, "undo", &undo)
			if len(undo) != 1 || undo[0].Index != 0 || undo[0].Mechanism != want.Undo[0].Mechanism || undo[0].Summary != want.Undo[0].Summary {
				t.Errorf("read %d undo: %+v", call, undo)
			}
		}
		if f.calls.Load() != 2 {
			t.Errorf("the engine answered %d times for two reads, want 2 (live, uncached)", f.calls.Load())
		}
		if planIDs[0] == planIDs[1] {
			t.Error("both reads carry the same plan_id; the second is not a fresh preview")
		}
		if f.commands.Load() != 6 {
			t.Errorf("the host saw %d preview commands for two reads, want 6", f.commands.Load())
		}
	})
}

// @spec api-remediation
// @ac AC-13
// A plan the engine could not produce is 502 remediation.plan_failed with a
// closed detail.reason, and the body never echoes the engine's error text.
func TestProtectedPlanFailureIsClosed(t *testing.T) {
	t.Run("api-remediation/AC-13", func(t *testing.T) {
		const leaked = "engine internals: /var/lib/kensa/state.db row 42"
		f := newProtectedPlanFixture(t, func(int64) (*kensa.RemediationPlan, kensa.FailureReason, error) {
			return nil, kensa.ReasonKensaError, errors.New(leaked)
		})
		status, fields, raw := f.read(t)
		var envelope struct {
			Code   string         `json:"code"`
			Detail map[string]any `json:"detail"`
		}
		field(t, fields, "error", &envelope)
		if status != http.StatusBadGateway || envelope.Code != "remediation.plan_failed" || envelope.Detail["reason"] != "kensa_error" {
			t.Fatalf("status=%d body=%s", status, raw)
		}
		if strings.Contains(raw, "engine internals") || strings.Contains(raw, "state.db") {
			t.Fatalf("the plan failure echoes the engine's error text: %s", raw)
		}
	})
}

// @spec api-remediation
// @ac AC-15
// A plan read returns the engine's rendered before[].summary verbatim and
// writes no remediation_transactions row. Ported from main's
// TestAPI_Remediation_PlanSummariesAreNeverStored.
func TestProtectedPlanSummariesAreNeverStored(t *testing.T) {
	t.Run("api-remediation/AC-15", func(t *testing.T) {
		f := newProtectedPlanFixture(t, func(call int64) (*kensa.RemediationPlan, kensa.FailureReason, error) {
			return planAnswer(call), "", nil
		})
		count := func() int {
			var n int
			if err := f.pool.QueryRow(context.Background(), "SELECT count(*) FROM remediation_transactions").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before := count()
		status, fields, raw := f.read(t)
		if status != http.StatusOK {
			t.Fatalf("status %d body %s", status, raw)
		}
		var captures []struct {
			Index     int    `json:"index"`
			Mechanism string `json:"mechanism"`
			Summary   string `json:"summary"`
		}
		field(t, fields, "before", &captures)
		want := planAnswer(1).Before[0]
		if len(captures) != 1 || captures[0].Index != want.Index || captures[0].Mechanism != want.Mechanism || captures[0].Summary != want.Summary {
			t.Errorf("before: %+v, want the engine's rendered capture %+v", captures, want)
		}
		if after := count(); after != before {
			t.Errorf("a plan read wrote %d remediation_transactions rows, want 0", after-before)
		}
	})
}

// @spec api-remediation
// @ac AC-13
// The plan endpoint enforces remediation:read before it reads the request,
// and keeps no cache, memo or TTL. Every built-in role holds remediation:read,
// so the gate is checked in the source; TestProtectedPlanIsLive is the runtime
// proof that nothing is cached.
func TestProtectedPlanGateAndNoCache(t *testing.T) {
	t.Run("api-remediation/AC-13", func(t *testing.T) {
		raw, err := os.ReadFile("remediation_handlers.go")
		if err != nil {
			t.Fatal(err)
		}
		src := string(raw)
		start := strings.Index(src, "func (h *handlers) GetRemediationPlan(")
		if start < 0 {
			t.Fatal("GetRemediationPlan has moved; this check is stale")
		}
		body := src[start:]
		body = body[:strings.Index(body, "\n}\n")]
		gate := strings.Index(body, "auth.EnforcePermission(w, r, auth.RemediationRead)")
		read := strings.Index(body, "h.remediationSvc.Get(")
		if gate < 0 || read < 0 || gate > read {
			t.Error("the plan endpoint must enforce remediation:read before it reads the request")
		}
		for _, bad := range []string{"cache", "memo", "ttl"} {
			if strings.Contains(strings.ToLower(body), bad) {
				t.Errorf("the plan must be live; found %q in the handler", bad)
			}
		}
	})
}

// @spec api-remediation
// @ac AC-22
// Restated from 1.10.0 (OW-106), where an unloaded rule corpus left the plan
// closure nil and the 503 said "planning needs the Kensa rule corpus, which
// is not loaded on this server": the protected preview loads its corpus per
// read, and a corpus that does not load is 503 remediation.plan_unavailable
// with detail.reason corpus_unavailable under the fixed message, never an
// empty plan, and the host is not contacted.
func TestProtectedPlanCorpusUnavailable(t *testing.T) {
	t.Run("api-remediation/AC-22", func(t *testing.T) {
		f := newProtectedPlanFixtureWithRules(t, filepath.Join(t.TempDir(), "no-rules-here"), func(call int64) (*kensa.RemediationPlan, kensa.FailureReason, error) {
			return planAnswer(call), "", nil
		})
		status, fields, raw := f.read(t)
		var envelope struct {
			Code      string         `json:"code"`
			Fault     string         `json:"fault"`
			Retryable bool           `json:"retryable"`
			Message   string         `json:"human_message"`
			Detail    map[string]any `json:"detail"`
		}
		field(t, fields, "error", &envelope)
		if status != http.StatusServiceUnavailable || envelope.Code != "remediation.plan_unavailable" || envelope.Fault != "server" || envelope.Retryable ||
			envelope.Message != "the dependencies needed for a protected preview are unavailable" || envelope.Detail["reason"] != "corpus_unavailable" {
			t.Fatalf("status=%d body=%s", status, raw)
		}
		if f.calls.Load() != 0 || f.commands.Load() != 0 {
			t.Fatalf("with no corpus the engine answered %d times and the host saw %d commands, want 0 and 0", f.calls.Load(), f.commands.Load())
		}
	})
}
