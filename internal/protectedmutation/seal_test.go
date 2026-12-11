package protectedmutation

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

type fixturePolicy struct{}

func (fixturePolicy) LoadSecurity(context.Context) (systemconfig.SecurityConfig, error) {
	return systemconfig.SecurityConfig{}, nil
}

// fixtureSigning composes without touching KENSA_SIGNING_KEY. Tests that
// assert which key signs use their own Signing (signing_compose_fixture_test.go).
func fixtureSigning() Signing {
	return Signing{KeyID: "fixture-key", Compose: func(compose func() error) (string, error) { return "fixture-key", compose() }}
}

func fixtureOperation(t *testing.T, f *storeFixture, setup ...func(*credprotect.Store, uuid.UUID)) (*Coordinator, *Operation, Claim) {
	t.Helper()
	c := fixtureCoordinator(t, f, setup...)
	claim, budget := f.claim(t)
	op, e := c.Prepare(context.Background(), claim, budget)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = op.Close() })
	return c, op, claim
}

// fixtureCoordinator builds the fixture coordinator without preparing an
// operation, for tests that change its state before Prepare.
func fixtureCoordinator(t *testing.T, f *storeFixture, setup ...func(*credprotect.Store, uuid.UUID)) *Coordinator {
	t.Helper()
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "wrapper")
	material := make([]byte, secretkey.KeySize)
	if _, e := rand.Read(material); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(path, material, 0600); e != nil {
		t.Fatal(e)
	}
	key, e := secretkey.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	process, e := credprotect.StartProcess(ctx, f.pool, key)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(process.Close)
	f.store.state.deps.Observations = process.Observations()
	var owner uuid.UUID
	if e = f.pool.QueryRow(ctx, "SELECT requested_by FROM remediation_requests WHERE id=$1", f.request).Scan(&owner); e != nil {
		t.Fatal(e)
	}
	credentialID := uuid.New()
	if _, e = f.pool.Exec(ctx, "INSERT INTO credentials(id,scope,name,username,auth_method,encrypted_password,created_by,is_default) VALUES($1,'system','mutation-fixture','ops','password','fixture-not-decrypted',$2,true)", credentialID, owner); e != nil {
		t.Fatal(e)
	}
	for _, configure := range setup {
		configure(process.Observations(), credentialID)
	}
	c, e := NewCoordinator(ctx, MutationDependencies{Store: f.store, Process: process, KnownHosts: knownhosts.NewStore(f.pool), HostKeyMode: owssh.ModeTOFU, Policy: fixturePolicy{}, NativeStorePath: filepath.Join(t.TempDir(), "native.sqlite"), Signing: fixtureSigning()})
	if e != nil {
		t.Fatal(e)
	}
	c.state.prepare = func(*Operation) error { return nil }
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// @spec system-kensa-executor
// @ac AC-33
func TestMutationSealedEngineReturn(t *testing.T) {
	t.Run("system-kensa-executor/AC-33", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		sentinel := errors.New("semantic failure after progress")
		original := &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{{TxnID: uuid.New(), Status: "partially_applied", Evidence: []byte(`{"captured":true}`), PreStates: []mutationresult.PreState{{Index: 0, Mechanism: "fixture", Capturable: true, Data: map[string]any{"nested": []any{map[string]any{"value": "before"}}}}}}}}
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return original, nil, sentinel
		}
		displayed, e := c.Apply(f.ctx, op)
		if !errors.Is(e, sentinel) || displayed == nil {
			t.Fatal("return identity", e)
		}
		displayed.Transactions[0].Status = "committed"
		displayed.Transactions[0].Evidence[0] = 'x'
		displayed.Transactions[0].PreStates[0].Data["nested"].([]any)[0].(map[string]any)["value"] = "changed"
		original.Transactions[0].Status = "committed"
		displayed = nil
		_ = displayed
		outcome, e := op.Finish(nil)
		if !errors.Is(e, sentinel) {
			t.Fatal("caller dropped engine failure", e)
		}
		frozen, e := f.store.FreezeTerminal(claim, outcome)
		if e != nil {
			t.Fatal(e)
		}
		execution := frozen.state.input.Execution
		if !execution.Failure.EnginePresent || execution.Apply.Transactions[0].Status != "partially_applied" || string(execution.Apply.Transactions[0].Evidence) != `{"captured":true}` {
			t.Fatal("sealed result replaced", execution)
		}
		if execution.Apply.Transactions[0].PreStates[0].Data["nested"].([]any)[0].(map[string]any)["value"] != "before" {
			t.Fatal("nested result alias escaped")
		}
		if _, e = f.store.FreezeUnstarted(claim, claim.state.budget, context.Canceled); e == nil {
			t.Fatal("unstarted freeze erased engine return")
		}
		if _, e = op.Finish(context.Canceled); !errors.Is(e, ErrOutcomeSealed) || !errors.Is(e, sentinel) {
			t.Fatal("sealed failure replaced", e)
		}
	})
}

type mutableEngineError struct{ canceled bool }

func (e *mutableEngineError) Error() string        { return "mutable engine error" }
func (e *mutableEngineError) Is(target error) bool { return e.canceled && target == context.Canceled }

// @spec system-kensa-executor
// @ac AC-33
func TestMutationErrorFactsCapturedOnce(t *testing.T) {
	t.Run("system-kensa-executor/AC-33", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		engineError := &mutableEngineError{canceled: false}
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture"}, nil, engineError
		}
		if _, e := c.Apply(f.ctx, op); !errors.Is(e, engineError) || errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
		engineError.canceled = true
		out, e := op.Finish(nil)
		if !errors.Is(e, engineError) {
			t.Fatal("captured identity lost", e)
		}
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		if frozen.state.input.Execution.Failure.Canceled || frozen.state.input.Execution.Failure.PrimaryReason != "engine_failed" {
			t.Fatal("failure reclassified after public return", frozen.state.input.Execution.Failure)
		}
	})
}

// @spec system-kensa-executor
// @ac AC-33
func TestMutationRawEvidenceBytes(t *testing.T) {
	t.Run("system-kensa-executor/AC-33", func(t *testing.T) {
		f := newStoreFixture(t, true)
		c, op, claim := fixtureOperation(t, f)
		raw := []byte(" { \"raw\" :  1 } \n")
		c.state.run = func(context.Context, *Operation) (*mutationresult.ApplyResult, *mutationresult.RollbackResult, error) {
			return &mutationresult.ApplyResult{HostID: f.host, RuleID: "mutation-fixture", Transactions: []mutationresult.Transaction{{TxnID: uuid.New(), Status: "partially_applied", Evidence: raw}}}, nil, errors.New("partial")
		}
		_, _ = c.Apply(f.ctx, op)
		out, _ := op.Finish(nil)
		frozen, e := f.store.FreezeTerminal(claim, out)
		if e != nil {
			t.Fatal(e)
		}
		if !bytes.Contains(frozen.state.input.Execution.NativeBytes, []byte(base64.StdEncoding.EncodeToString(raw))) {
			t.Fatal("native return encoding lost raw JSON bytes")
		}
	})
}
