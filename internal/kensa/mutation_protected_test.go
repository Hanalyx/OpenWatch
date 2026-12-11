package kensa

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/google/uuid"
)

// @spec system-kensa-executor
// @ac AC-37
func TestMutationProtectedExecutorNeverFallsBack(t *testing.T) {
	t.Run("system-kensa-executor/AC-37", func(t *testing.T) {
		calls := 0
		legacy := NewExecutor(nil, nil).WithRemediateFunc(func(context.Context, uuid.UUID, string) (*RemediationRunResult, FailureReason, error) {
			calls++
			return nil, "", nil
		}, func(context.Context, uuid.UUID, uuid.UUID) (*RollbackRunResult, FailureReason, error) {
			calls++
			return nil, "", nil
		})
		protected := legacy.WithMutationCoordinator(nil)
		if _, e := protected.ApplyProtected(context.Background(), &protectedmutation.Operation{}); e == nil {
			t.Fatal("unbound apply accepted")
		}
		if _, e := protected.RollbackProtected(context.Background(), &protectedmutation.Operation{}); e == nil {
			t.Fatal("unbound rollback accepted")
		}
		if calls != 0 {
			t.Fatal("protected operation fell back to legacy transport", calls)
		}
	})
}
