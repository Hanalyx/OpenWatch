//go:build openwatch_adapter_fixture

package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/auth"
	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/mutationjob"
	"github.com/Hanalyx/openwatch/internal/notifyfeed"
	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	"github.com/Hanalyx/openwatch/internal/queue"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/transactionlog"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// rollbackRetryAPIFixture executes one fixed, protected synthetic apply over
// loopback SSH. Its retained journal permits enqueue only, not a native rollback.
func rollbackRetryAPIFixture(t *testing.T) (string, *pgxpool.Pool, *Server, uuid.UUID, *readfixture.Fixture) {
	t.Helper()
	return protectedApplyAPIFixture(t, protectedmutation.AdapterFixtureMutationComplete)
}

// protectedApplyAPIFixture records one protected synthetic apply whose engine
// return is the given fixture mode. A partial-error engine return is the
// engine's failure, not the fixture's, so only a complete mode must apply
// without error.
func protectedApplyAPIFixture(t *testing.T, mode protectedmutation.AdapterFixtureMutationMode) (string, *pgxpool.Pool, *Server, uuid.UUID, *readfixture.Fixture) {
	t.Helper()
	url, pool, srv := freshAPIServerWithHandles(t)
	ctx := correlation.Set(context.Background(), "rollback-retry-api-fixture")
	host := seedHostForIntel(t, pool)
	credential := uuid.New()
	if _, e := pool.Exec(ctx, "INSERT INTO credentials(id,scope,name,username,auth_method,encrypted_password,created_by,is_default) VALUES($1,'system','rollback-api-fixture','ops','password','fixture-replaced-before-use',$2,true)", credential, roleUserIDs[auth.RoleAdmin]); e != nil {
		t.Fatal(e)
	}
	network := readfixture.Attach(t, pool, host, credential, func(s gossh.Session) { _, _ = fmt.Fprintln(s, "0"); _ = s.Exit(0) })
	request := seedRemediationInStatus(t, pool, host, roleUserIDs[auth.RoleOpsLead], "mutation-fixture", "approved")
	store, e := protectedmutation.NewAdapterFixtureMutationStore(t, protectedmutation.Dependencies{Pool: pool, QueueKey: srv.handlers.scanQueueKey, Observations: network.Process.Observations(), Journal: srv.handlers.remediationSvc, Current: transactionlog.NewWriter(pool, nil), Feed: notifyfeed.NewGovernanceProjector(notifyfeed.NewStore(pool))})
	if e != nil {
		t.Fatal(e)
	}
	srv.WithProtectedMutations(store)
	coordinator, e := protectedmutation.NewAdapterFixtureMutationCoordinator(t, ctx, protectedmutation.MutationDependencies{Store: store, Process: network.Process, KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: network.Policy, NativeStorePath: filepath.Join(t.TempDir(), "native.sqlite")}, mode)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = coordinator.Close() }()
	if _, e = store.Enqueue(ctx, protectedmutation.EnqueueRequest{RequestID: request, Kind: mutationjob.Apply, Actor: audit.SystemActor()}); e != nil {
		t.Fatal(e)
	}
	job, jobCtx, e := queue.Dequeue(ctx, pool)
	if e != nil {
		t.Fatal(e)
	}
	verified, e := store.VerifyJob(job)
	if e != nil {
		t.Fatal(e)
	}
	budget, e := credprotect.NewMutationBudget(jobCtx, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	defer budget.Close()
	begun, e := store.BindClaim(jobCtx, job, verified, budget)
	if e != nil || begun.RecordOnly {
		t.Fatal(e)
	}
	op, e := coordinator.Prepare(budget.WorkContext(), begun.Claim, budget)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = op.Close() }()
	complete := mode == protectedmutation.AdapterFixtureMutationComplete || mode == protectedmutation.AdapterFixtureMutationStaged
	if _, e = coordinator.Apply(budget.WorkContext(), op); e != nil && complete {
		t.Fatal(e)
	}
	out, e := op.Finish(nil)
	if e != nil && complete {
		t.Fatal(e)
	}
	frozen, e := store.FreezeTerminal(begun.Claim, out)
	if e != nil {
		t.Fatal(e)
	}
	if e = budget.Record(func(ctx context.Context) error { _, e := store.RecordFrozen(ctx, begun.Claim, frozen); return e }); e != nil {
		t.Fatal(e)
	}
	return url, pool, srv, request, network
}

type lostRollbackResponse struct {
	base   http.RoundTripper
	status int
	cause  error
}

func (l *lostRollbackResponse) RoundTrip(r *http.Request) (*http.Response, error) {
	response, e := l.base.RoundTrip(r)
	if e != nil {
		return nil, e
	}
	l.status = response.StatusCode
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	return nil, l.cause
}

// @spec api-remediation
// @ac AC-36
func TestAPIMutationRollbackLostResponseRetry(t *testing.T) {
	t.Run("api-remediation/AC-36", func(t *testing.T) {
		url, pool, srv, request, network := rollbackRetryAPIFixture(t)
		endpoint := url + "/api/v1/remediation/requests/" + request.String() + ":rollback"
		denied := doReq(t, asRole(t, http.MethodPost, endpoint, auth.RoleViewer, map[string]any{}))
		_ = denied.Body.Close()
		if denied.StatusCode != http.StatusForbidden {
			t.Fatal(denied.StatusCode)
		}
		// Drop the response after a real handler has committed its first enqueue.
		lost := errors.New("fixture loses response after committed enqueue")
		transport := &lostRollbackResponse{base: &http.Transport{}, cause: lost}
		client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
		defer transport.base.(*http.Transport).CloseIdleConnections()
		if response, e := client.Do(asRole(t, http.MethodPost, endpoint, auth.RoleSecurityAdmin, map[string]any{})); response != nil || !errors.Is(e, lost) || transport.status != http.StatusAccepted {
			t.Fatal("first response was not lost after acceptance", response, e, transport.status)
		}
		var original, action, target uuid.UUID
		var payload []byte
		if e := pool.QueryRow(context.Background(), "SELECT job_id,id,target_txn_id,(SELECT payload FROM job_queue WHERE id=a.job_id) FROM mutation_actions a WHERE request_id=$1 AND kind='rollback'", request).Scan(&original, &action, &target, &payload); e != nil {
			t.Fatal(e)
		}
		parsed, e := mutationjob.Verify(srv.handlers.scanQueueKey, payload)
		if e != nil || parsed.TargetTxnID != target || parsed.ActionID != action || parsed.Actor.ID != roleUserIDs[auth.RoleSecurityAdmin].String() {
			t.Fatal("first intent not bound", e)
		}
		requests := make([]*http.Request, 6)
		for i := range requests {
			requests[i] = asRole(t, http.MethodPost, endpoint, auth.RoleSecurityAdmin, map[string]any{})
		}
		var wg sync.WaitGroup
		responses := make(chan *http.Response, len(requests))
		failures := make(chan error, len(requests))
		httpClient := &http.Client{Timeout: 5 * time.Second}
		for _, req := range requests {
			wg.Add(1)
			go func() {
				defer wg.Done()
				r, e := httpClient.Do(req)
				if e != nil {
					failures <- e
				} else {
					responses <- r
				}
			}()
		}
		wg.Wait()
		close(responses)
		close(failures)
		for e := range failures {
			t.Error(e)
		}
		seen := 0
		for response := range responses {
			var body struct {
				JobID  uuid.UUID `json:"job_id"`
				Status string    `json:"status"`
			}
			e := json.NewDecoder(response.Body).Decode(&body)
			_ = response.Body.Close()
			seen++
			if e != nil || response.StatusCode != http.StatusAccepted || body.JobID != original || body.Status != "queued" {
				t.Error("lost-response retry changed identity", response.StatusCode, body, e)
			}
		}
		if seen != len(requests) {
			t.Fatal("lost responses in concurrent control", seen)
		}
		conflict := doReq(t, asRole(t, http.MethodPost, endpoint, auth.RoleAdmin, map[string]any{}))
		_ = conflict.Body.Close()
		if conflict.StatusCode != http.StatusConflict {
			t.Fatal("different principal reused action", conflict.StatusCode)
		}
		var actions, jobs, intents, entries int
		var unchanged bool
		if e = pool.QueryRow(context.Background(), "SELECT (SELECT count(*) FROM mutation_actions WHERE request_id=$1 AND kind='rollback'),(SELECT count(*) FROM job_queue WHERE job_type='remediation'),(SELECT count(*) FROM audit_events WHERE action='remediation.rolled_back' AND detail->>'outcome'='queued'),(SELECT count(*) FROM mutation_entries),(SELECT payload=$3::jsonb FROM job_queue WHERE id=$2)", request, original, payload).Scan(&actions, &jobs, &intents, &entries, &unchanged); e != nil || actions != 1 || jobs != 2 || intents != 1 || entries != 1 || !unchanged {
			t.Fatal("retry duplicated or rewrote effects", actions, jobs, intents, entries, unchanged, e)
		}
		if network.Execs.Load() != 2 || network.Authentications.Load() != 1 {
			t.Fatal("rollback enqueue repeated SSH", network.Execs.Load(), network.Authentications.Load())
		}
	})
}
