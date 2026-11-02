package kensa

import (
	"context"
	"errors"
	"testing"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/google/uuid"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
)

type partialMutationService struct {
	apply    *kensaapi.RemediationResult
	rollback *kensaapi.RollbackResult
	cause    error
}

func (s partialMutationService) Remediate(context.Context, kensaapi.HostConfig, []*kensaapi.Rule, ...kensaapi.RunOption) (*kensaapi.RemediationResult, error) {
	return s.apply, s.cause
}
func (s partialMutationService) Rollback(context.Context, kensaapi.HostConfig, uuid.UUID) (*kensaapi.RollbackResult, error) {
	return s.rollback, s.cause
}

// @spec system-kensa-executor
// @ac AC-33
func TestMutationPartialResultBoundaries(t *testing.T) {
	t.Run("system-kensa-executor/AC-33", func(t *testing.T) {
		sentinel := errors.New("engine failure after progress")
		for _, tc := range []struct {
			name  string
			cause error
		}{{"sentinel", sentinel}, {"canceled", context.Canceled}, {"deadline", context.DeadlineExceeded}} {
			t.Run(tc.name, func(t *testing.T) {
				host, txn := uuid.New(), uuid.New()
				partial := &RemediationRunResult{HostID: host, RuleID: "mutation-fixture", Transactions: []RemediationTxn{{TxnID: txn, Status: "partially_applied", Evidence: []byte(`{"progress":1}`)}}}
				rollback := &RollbackRunResult{Status: "partially_restored", Evidence: []byte(`{"restored":false}`)}
				e := NewExecutor(nil, nil).WithRemediateFunc(func(context.Context, uuid.UUID, string) (*RemediationRunResult, FailureReason, error) {
					return partial, ReasonKensaError, tc.cause
				}, func(context.Context, uuid.UUID, uuid.UUID) (*RollbackRunResult, FailureReason, error) {
					return rollback, ReasonKensaError, tc.cause
				})
				got, err := e.Remediate(context.Background(), host, "mutation-fixture")
				if !errors.Is(err, tc.cause) {
					t.Errorf("apply error identity lost: %v", err)
				}
				if got == nil || len(got.Transactions) != 1 || got.Transactions[0].TxnID != txn {
					t.Errorf("executor discarded partial apply: %#v", got)
				}
				rb, err := e.Rollback(context.Background(), host, txn)
				if !errors.Is(err, tc.cause) {
					t.Errorf("rollback error identity lost: %v", err)
				}
				if rb == nil || string(rb.Evidence) != string(rollback.Evidence) {
					t.Errorf("executor discarded partial rollback: %#v", rb)
				}
			})
		}
	})
}

// @spec system-kensa-executor
// @ac AC-33
func TestMutationAdapterPartialResult(t *testing.T) {
	t.Run("system-kensa-executor/AC-33", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		host := seedHost(t, pool, seedUser(t, pool))
		now := time.Now().UTC()
		txn := uuid.New()
		sentinel := errors.New("engine partial return")
		raw := &kensaapi.RemediationResult{Transactions: []kensaapi.TransactionResult{{TransactionID: txn, Status: kensaapi.StatusPartiallyApplied, StartedAt: now, FinishedAt: now, PreStates: []kensaapi.PreState{{StepIndex: 0, Mechanism: "sysctl_set", Capturable: true, Data: map[string]any{"nested": map[string]any{"value": "before"}}}}}}}
		service := partialMutationService{apply: raw, rollback: &kensaapi.RollbackResult{Success: false, PartialRestore: true, Detail: "partial restore"}, cause: sentinel}
		corpus := &corpusCache{rules: []*kensaapi.Rule{{ID: "mutation-fixture"}}}
		got, _, err := makeRemediate(RemediateFuncDeps{Pool: pool}, corpus, service)(context.Background(), host, "mutation-fixture")
		if !errors.Is(err, sentinel) {
			t.Errorf("adapter error identity: %v", err)
		}
		if got == nil || len(got.Transactions) != 1 || got.Transactions[0].TxnID != txn {
			t.Errorf("adapter discarded partial apply: %#v", got)
		}
		rb, _, err := makeRollback(RemediateFuncDeps{Pool: pool}, service)(context.Background(), host, txn)
		if !errors.Is(err, sentinel) {
			t.Errorf("adapter rollback error identity: %v", err)
		}
		if rb == nil || len(rb.Evidence) == 0 {
			t.Errorf("adapter discarded partial rollback: %#v", rb)
		}
		if rb != nil && rb.Status != "partially_restored" {
			t.Errorf("adapter discarded PartialRestore state: %s", rb.Status)
		}
	})
}
