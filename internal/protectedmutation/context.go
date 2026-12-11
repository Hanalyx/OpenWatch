package protectedmutation

import "context"

// operationContext pins both owners. A cancellation callback cannot replace a
// deadline error with context.Canceled, and a detached engine context cannot add time.
func operationContext(parent, caller context.Context) (context.Context, context.CancelFunc, func() bool) {
	var work context.Context
	var cancel context.CancelFunc
	if deadline, ok := caller.Deadline(); ok {
		work, cancel = context.WithDeadline(parent, deadline)
	} else {
		work, cancel = context.WithCancel(parent)
	}
	stop := context.AfterFunc(caller, func() {
		if caller.Err() != context.DeadlineExceeded {
			cancel()
		}
	})
	return work, cancel, stop
}
func (s *operationState) executionContext() context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.engineWork != nil {
		return s.engineWork
	}
	return s.work
}
