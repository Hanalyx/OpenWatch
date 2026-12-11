package kensa

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/secretkey"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/queue"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

type unavailableReadKey struct{}

func (unavailableReadKey) Encrypt([]byte) ([]byte, error) {
	return nil, errors.New("fixture key unavailable")
}
func (unavailableReadKey) Decrypt([]byte) ([]byte, error) {
	return nil, errors.New("fixture key unavailable")
}

type readPolicy struct{}

func (*readPolicy) LoadSecurity(context.Context) (systemconfig.SecurityConfig, error) {
	return systemconfig.SecurityConfig{}, nil
}

// @spec system-kensa-executor
// @ac AC-25
func TestReadOperationSetupFailureKeepsRecording(t *testing.T) {
	t.Run("system-kensa-executor/AC-25", func(t *testing.T) {
		if _, err := NewReadCoordinator(ReadDependencies{}); err == nil {
			t.Fatal("empty composition accepted")
		}
		pool := dbtest.FreshPool(t)
		process, err := credprotect.StartProcess(context.Background(), pool, unavailableReadKey{})
		if process == nil || err == nil {
			t.Fatal("fixture must have unavailable admission")
		}
		defer process.Close()
		deps := ReadDependencies{Process: process, Store: process.Observations(), KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: &readPolicy{}, ScanCeiling: 10 * time.Minute, PreviewCeiling: time.Minute}
		coordinator, err := NewReadCoordinator(deps)
		if err != nil {
			t.Fatal(err)
		}
		foreign := deps
		foreign.Store = credprotect.New(pool)
		if _, err = NewReadCoordinator(foreign); err == nil {
			t.Fatal("foreign store accepted")
		}
		invalid := deps
		invalid.Policy = (*readPolicy)(nil)
		if _, err = NewReadCoordinator(invalid); err == nil {
			t.Fatal("typed nil policy accepted")
		}
		id, host := uuid.New(), uuid.New()
		budget, err := credprotect.NewReadBudget(context.Background(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer budget.Close()
		op, err := coordinator.BeginWithBudget(context.Background(), ReadRequest{ID: id, HostID: host, Kind: ScanRead, Lease: queue.Lease{JobID: id, Token: uuid.New()}}, budget)
		if op == nil || !errors.Is(err, credprotect.ErrProcessUnavailable) {
			t.Fatalf("record-only operation lost: %v %v", op, err)
		}
		if op.Origin().Provenance().OperationID != uuid.Nil {
			t.Fatal("failed admission captured an origin")
		}
		if _, err = json.Marshal(op); err == nil {
			t.Fatal("operation serialized")
		}
		if op.WorkContext().Err() == nil {
			t.Fatal("setup failure retained work authority")
		}
		diagnostic, finishErr := op.Finish()
		if !errors.Is(finishErr, credprotect.ErrProcessUnavailable) || diagnostic.Version != 1 {
			t.Fatalf("finish lost first cause: %+v %v", diagnostic, finishErr)
		}
		recorded := false
		if err = op.Record(func(ctx context.Context) error {
			recorded = true
			if ctx.Err() != nil {
				t.Fatal("recording canceled with work")
			}
			deadline, ok := ctx.Deadline()
			if !ok || time.Until(deadline) > credprotect.RecordingReserve {
				t.Fatal("recording allowance renewed")
			}
			return nil
		}); err != nil || !recorded {
			t.Fatalf("recording lost: %v", err)
		}
		_ = op.Close()
		_ = op.Close()
		if err = op.Record(func(context.Context) error { t.Fatal("closed operation recorded"); return nil }); err == nil {
			t.Fatal("closed recording succeeded")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-29
func TestReadOperationNeverRenewsBudget(t *testing.T) {
	t.Run("system-kensa-executor/AC-29", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		process, _ := credprotect.StartProcess(context.Background(), pool, unavailableReadKey{})
		if process == nil {
			t.Fatal("missing fixture process")
		}
		defer process.Close()
		coordinator, err := NewReadCoordinator(ReadDependencies{Process: process, Store: process.Observations(), KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: &readPolicy{}})
		if err != nil {
			t.Fatal(err)
		}
		if coordinator.Ceiling(ScanRead) != 600*time.Second || coordinator.Ceiling(PreviewRead) != 60*time.Second {
			t.Fatal("wrong entry ceilings")
		}
		parent, cancel := context.WithCancel(context.Background())
		budget, err := credprotect.NewReadBudget(parent, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer budget.Close()
		cancel()
		op, err := coordinator.BeginWithBudget(parent, ReadRequest{ID: uuid.New(), HostID: uuid.New(), Kind: PreviewRead, RuleID: "example"}, budget)
		if op == nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled begin: %v", err)
		}
		_, again := op.Finish()
		if !errors.Is(again, context.Canceled) {
			t.Fatal("finish erased cancellation", again)
		}
		if err = op.Record(func(ctx context.Context) error { return ctx.Err() }); err != nil {
			t.Fatal("original recording budget unavailable", err)
		}
		_ = op.Close()
		if op, err = coordinator.BeginWithBudget(context.Background(), ReadRequest{}, nil); op != nil || err == nil {
			t.Fatal("missing budget minted an operation")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-25
func TestReadOriginWithoutAccount(t *testing.T) {
	t.Run("system-kensa-executor/AC-25", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		ctx := context.Background()
		path := filepath.Join(t.TempDir(), "fixture-key")
		if err := os.WriteFile(path, make([]byte, secretkey.KeySize), 0600); err != nil {
			t.Fatal(err)
		}
		key, err := secretkey.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		process, err := credprotect.StartProcess(ctx, pool, key)
		if process != nil {
			defer process.Close()
		}
		if err != nil {
			t.Fatal(err)
		}
		owner, host := uuid.New(), uuid.New()
		if _, err = pool.Exec(ctx, "INSERT INTO users(id,username,email,password_hash) VALUES($1,'read-origin','read-origin@example.test','fixture')", owner); err != nil {
			t.Fatal(err)
		}
		if _, err = pool.Exec(ctx, "INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'read-origin','192.0.2.4',$2)", host, owner); err != nil {
			t.Fatal(err)
		}
		coordinator, err := NewReadCoordinator(ReadDependencies{Process: process, Store: process.Observations(), KnownHosts: knownhosts.NewStore(pool), HostKeyMode: owssh.ModeTOFU, Policy: &readPolicy{}})
		if err != nil {
			t.Fatal(err)
		}
		for _, kind := range []ReadKind{ScanRead, PreviewRead} {
			request := ReadRequest{ID: uuid.New(), HostID: host, Kind: kind}
			if kind == ScanRead {
				request.Lease = queue.Lease{JobID: request.ID, Token: uuid.New()}
			} else {
				request.RuleID = "fixture"
			}
			budget, err := credprotect.NewReadBudget(ctx, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			op, err := coordinator.BeginWithBudget(ctx, request, budget)
			if op == nil || !errors.Is(err, credential.ErrNoCredential) {
				t.Fatalf("no-account setup lost cause: %v", err)
			}
			want := credprotect.ObservationKensaScan
			if kind == PreviewRead {
				want = credprotect.ObservationKensaPreview
			}
			if op.Origin().Consumer() != want || op.Origin().Provenance().HostID != host {
				t.Fatal("wrong read origin")
			}
			_ = op.Close()
		}
		var submissions int
		if err = pool.QueryRow(ctx, "SELECT count(*) FROM credprotect_submissions").Scan(&submissions); err != nil || submissions != 0 {
			t.Fatalf("setup made submissions: %d %v", submissions, err)
		}
	})
}

// @spec system-kensa-executor
// @ac AC-30
func TestReadOperationRecordWaitsForJoin(t *testing.T) {
	t.Run("system-kensa-executor/AC-30", func(t *testing.T) {
		budget, err := credprotect.NewReadBudget(context.Background(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer budget.Close()
		st := &readOperationState{budget: budget, work: budget.WorkContext(), cancel: func() {}, stopCaller: func() bool { return true }}
		op := &ReadOperation{state: st}
		st.tasks.Add(1)
		done := make(chan struct{})
		go func() { defer close(done); _, _ = op.Finish() }()
		<-budget.WorkContext().Done()
		var called bool
		err = op.Record(func(context.Context) error { called = true; return nil })
		st.tasks.Done()
		<-done
		if called || err == nil {
			t.Fatal("recording ran before owned work joined")
		}
		if err = op.Record(func(context.Context) error { return nil }); err != nil {
			t.Fatal("joined operation cannot record", err)
		}
		_ = op.Close()
	})
}
