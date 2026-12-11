package kensa

import (
	"context"

	"github.com/Hanalyx/openwatch/internal/protectedmutation"
	"github.com/google/uuid"
)

// WithMutationCoordinator binds only the owned mutation path. Composition uses
// this returned Executor for both scans and mutations to share its host guard.
func (e *Executor) WithMutationCoordinator(c *protectedmutation.Coordinator) *Executor {
	if e == nil {
		return nil
	}
	return &Executor{credential: e.credential, emit: e.emit, clock: e.clock, scanFunc: e.scanFunc, readScanFunc: e.readScanFunc, remediateFunc: e.remediateFunc, rollbackFunc: e.rollbackFunc, mutationCoordinator: c}
}
func (e *Executor) UsesMutationCoordinator(c *protectedmutation.Coordinator) bool {
	return e != nil && c != nil && e.mutationCoordinator == c
}
func (e *Executor) ApplyProtected(ctx context.Context, o *protectedmutation.Operation) (*RemediationRunResult, error) {
	if e == nil || ctx == nil || o == nil || o.HostID() == uuid.Nil || e.mutationCoordinator == nil {
		return nil, protectedmutation.ErrInvalid
	}
	if _, busy := e.inFlight.LoadOrStore(o.HostID(), struct{}{}); busy {
		return nil, ErrHostBusy
	}
	defer e.inFlight.Delete(o.HostID())
	return e.mutationCoordinator.Apply(ctx, o)
}
func (e *Executor) RollbackProtected(ctx context.Context, o *protectedmutation.Operation) (*RollbackRunResult, error) {
	if e == nil || ctx == nil || o == nil || o.HostID() == uuid.Nil || e.mutationCoordinator == nil {
		return nil, protectedmutation.ErrInvalid
	}
	if _, busy := e.inFlight.LoadOrStore(o.HostID(), struct{}{}); busy {
		return nil, ErrHostBusy
	}
	defer e.inFlight.Delete(o.HostID())
	return e.mutationCoordinator.Rollback(ctx, o)
}
