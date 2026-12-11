// @spec api-remediation
//
// Service criteria added by the v1.9.0 concrete backfill (DSN-gated except
// where noted). Each test exercises a clause the earlier service tests did not
// reach.
//
//	AC-01  TestRequest_OpenStatusesBlockTerminalStatusesReopen
//	AC-04  TestRemediation_FreePathReachesNoHost
//	AC-14  TestRemediation_AlreadyCompliantIsReadOnTheRemediationPathOnly
//	AC-15  TestRemediation_PreStateSummaryPersistsWithKensaVersion
package remediation

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/db/corpustest"
)

// @ac AC-01
// AC-01: every in-flight status blocks a second request for the same host and
// rule, every terminal status lets a fresh one through, and the request keeps
// the scan run it was raised from.
func TestRequest_OpenStatusesBlockTerminalStatusesReopen(t *testing.T) {
	t.Run("api-remediation/AC-01", func(t *testing.T) {
		pool := freshPool(t)
		ctx := context.Background()
		user := seedUser(t, pool, "open")
		hostID := seedHost(t, pool, user)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))

		seed := func(rule, status string) {
			t.Helper()
			if _, err := pool.Exec(ctx,
				`INSERT INTO remediation_requests (id, host_id, rule_id, status, requested_by)
				 VALUES ($1, $2, $3, $4, $5)`, uuid.Must(uuid.NewV7()), hostID, rule, status, user); err != nil {
				t.Fatalf("seed %s: %v", status, err)
			}
		}
		for _, st := range []string{"pending_approval", "approved", "dry_run_complete", "executing"} {
			seed("rule-open-"+st, st)
			if _, err := svc.Request(ctx, hostID, "rule-open-"+st, nil, user, false); !errors.Is(err, ErrDuplicateOpen) {
				t.Errorf("request beside an open %s row: want ErrDuplicateOpen", st)
			}
		}
		for _, st := range []string{"rejected", "executed", "rolled_back", "failed", "staged", "reverted", "not_applied", "partially_applied"} {
			seed("rule-done-"+st, st)
			if _, err := svc.Request(ctx, hostID, "rule-done-"+st, nil, user, false); err != nil {
				t.Errorf("request after a %s row: want success, got an error", st)
			}
		}

		run := corpustest.CurrentRun(t, pool, hostID)
		rq, err := svc.Request(ctx, hostID, "rule-with-run", &run, user, false)
		if err != nil {
			t.Fatalf("request with scan run: %v", err)
		}
		if rq.ScanRunID == nil || *rq.ScanRunID != run {
			t.Error("the request did not keep the scan run it was raised from")
		}
		got, err := svc.Get(ctx, rq.ID)
		if err != nil || got.ScanRunID == nil || *got.ScanRunID != run {
			t.Error("the stored request did not keep the scan run")
		}
	})
}

// @ac AC-04
// AC-04: the free path reaches no host. Nothing internal/remediation links
// against can open SSH or run Kensa, and a full request, approve and reject
// cycle writes neither host_rule_state nor transactions.
func TestRemediation_FreePathReachesNoHost(t *testing.T) {
	t.Run("api-remediation/AC-04", func(t *testing.T) {
		out, err := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", ".").Output()
		if err != nil {
			t.Fatalf("go list -deps: %v", err)
		}
		forbidden := []string{
			"github.com/Hanalyx/openwatch/internal/ssh",
			"github.com/Hanalyx/openwatch/internal/kensa",
			"github.com/Hanalyx/kensa",
			"golang.org/x/crypto/ssh",
		}
		var hits []string
		for _, dep := range strings.Fields(string(out)) {
			for _, f := range forbidden {
				if dep == f || strings.HasPrefix(dep, f+"/") {
					hits = append(hits, dep)
				}
			}
		}
		if len(hits) > 0 {
			t.Errorf("internal/remediation links a host transport: %v", hits)
		}

		pool := freshPool(t)
		ctx := context.Background()
		requester := seedUser(t, pool, "req")
		reviewer := seedUser(t, pool, "rev")
		hostID := seedHost(t, pool, requester)
		seedRuleState(t, pool, hostID, "rule-free", "fail", `{"cis_rhel9_v2":["1.1"]}`)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))

		count := func(q string) int {
			var n int
			if err := pool.QueryRow(ctx, q).Scan(&n); err != nil {
				t.Fatalf("count: %v", err)
			}
			return n
		}
		txBefore := count(`SELECT count(*) FROM transactions`)
		a, err := svc.Request(ctx, hostID, "rule-free", nil, requester, true)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if _, err := svc.Approve(ctx, a.ID, reviewer, "ok"); err != nil {
			t.Fatalf("approve: %v", err)
		}
		b, err := svc.Request(ctx, hostID, "rule-free-2", nil, requester, true)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if _, err := svc.Reject(ctx, b.ID, reviewer, "no"); err != nil {
			t.Fatalf("reject: %v", err)
		}
		if n := count(`SELECT count(*) FROM transactions`); n != txBefore {
			t.Errorf("the free path wrote %d transactions rows, want 0", n-txBefore)
		}
		var status string
		if err := pool.QueryRow(ctx, `SELECT current_status FROM host_rule_state
			WHERE host_id = $1 AND rule_id = 'rule-free'`, hostID).Scan(&status); err != nil || status != "fail" {
			t.Error("the free path changed host_rule_state")
		}
	})
}

// @ac AC-14
// AC-14: AlreadyCompliant is consulted on the remediation path only. Reading
// it on the scan path would make every passing rule look like a remediation.
// Not DSN-gated.
func TestRemediation_AlreadyCompliantIsReadOnTheRemediationPathOnly(t *testing.T) {
	t.Run("api-remediation/AC-14", func(t *testing.T) {
		root := filepath.Join("..", "..")
		allowed := map[string]bool{
			"internal/kensa/remediatefunc.go":       true, // mapTxns, the remediation adapter
			"internal/worker/remediation_worker.go": true, // mapExecTxns
			// The protected remediation path: the result type the engine's
			// remediation transactions are copied into, and the adapter that
			// copies them.
			"internal/mutationresult/types.go":     true,
			"internal/protectedmutation/native.go": true,
		}
		var readers, sites []string
		for _, dir := range []string{"internal", "cmd"} {
			err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d os.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
					return nil
				}
				b, err := os.ReadFile(p)
				if err != nil {
					return err
				}
				rel, _ := filepath.Rel(root, p)
				rel = filepath.ToSlash(rel)
				for i, line := range strings.Split(string(b), "\n") {
					if strings.Contains(line, "AlreadyCompliant") {
						readers = append(readers, rel)
						sites = append(sites, fmt.Sprintf("%s:%d", rel, i+1))
					}
				}
				return nil
			})
			if err != nil {
				t.Fatalf("walk %s: %v", dir, err)
			}
		}
		var outside []string
		for i, r := range readers {
			if !allowed[r] && !strings.HasPrefix(r, "internal/remediation/") {
				outside = append(outside, sites[i])
			}
		}
		for _, site := range outside {
			t.Errorf("AlreadyCompliant is read outside the remediation path at %s", site)
		}
		// Positive control: the scan must still find the remediation-path
		// reads, or it is passing because it reads nothing.
		for _, f := range []string{"internal/kensa/remediatefunc.go", "internal/worker/remediation_worker.go", "internal/protectedmutation/native.go"} {
			found := false
			for _, r := range readers {
				found = found || r == f
			}
			if !found {
				t.Errorf("%s no longer reads AlreadyCompliant; the scan has lost its positive control", f)
			}
		}
	})
}

// @ac AC-15
// AC-15: the pre-state summary is persisted beside the Kensa version that
// produced it, and the raw capture beside both.
func TestRemediation_PreStateSummaryPersistsWithKensaVersion(t *testing.T) {
	t.Run("api-remediation/AC-15", func(t *testing.T) {
		pool := freshPool(t)
		ctx := context.Background()
		user := seedUser(t, pool, "ver")
		hostID := seedHost(t, pool, user)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		rq, err := svc.Request(ctx, hostID, "sshd-permit-root-no", nil, user, false)
		if err != nil {
			t.Fatalf("request: %v", err)
		}
		if _, err := svc.MarkExecuting(ctx, rq.ID); err != nil {
			t.Fatalf("mark executing: %v", err)
		}
		pre, _ := json.Marshal([]map[string]any{{
			"index": 0, "mechanism": "config_set", "capturable": true,
			"data": map[string]any{"line": "PermitRootLogin yes"}, "summary": "PermitRootLogin was yes",
		}})
		if _, err := svc.RecordExecution(ctx, rq.ID, "sshd-permit-root-no", []ExecTxn{{
			TxnID: uuid.Must(uuid.NewV7()), Status: "committed", PreState: pre,
			Mechanism: "config_set", KensaVersion: "v0.13.0",
		}}); err != nil {
			t.Fatalf("record execution: %v", err)
		}
		var version, summary, line string
		if err := pool.QueryRow(ctx, `
			SELECT coalesce(kensa_version, ''), pre_state->0->>'summary', pre_state->0->'data'->>'line'
			  FROM remediation_transactions WHERE request_id = $1`, rq.ID).Scan(&version, &summary, &line); err != nil {
			t.Fatalf("read journal row: %v", err)
		}
		if version != "v0.13.0" {
			t.Errorf("kensa_version = %q, want v0.13.0", version)
		}
		if summary != "PermitRootLogin was yes" {
			t.Error("the pre-state summary was not persisted")
		}
		if line != "PermitRootLogin yes" {
			t.Error("the raw capture was not persisted verbatim beside the summary")
		}
	})
}
