package liveness

import (
	"context"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// PrivilegeObservation reports only established execution as evaluated.
type PrivilegeObservation struct {
	Hints      connprofile.Profile
	Evaluation credprotect.ObservationEvaluation
	Reason     string
	OK         bool
	Err        error
}

// ProtectedPrivilegeProbeFunc receives the coordinator's origin and budget.
// It must not resolve another account or create an admission window.
type ProtectedPrivilegeProbeFunc func(context.Context, credprotect.ObservationOrigin, *credprotect.ReadBudget, time.Duration) PrivilegeObservation

func (s *Service) WithProtectedPrivilegeProbe(store *credprotect.Store, fn ProtectedPrivilegeProbeFunc) *Service {
	out := s.shallowCopy()
	out.observationStore = store
	out.protectedProbe = fn
	return out
}
func (s *Service) observationRepository() *credprotect.Store {
	if s.observationStore != nil {
		return s.observationStore
	}
	return credprotect.New(s.pool)
}
