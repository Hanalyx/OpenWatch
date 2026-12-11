package ssh

import (
	"context"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

type attemptStore struct {
	store      *credprotect.Store
	protection Protection
}

func (s attemptStore) Status(ctx context.Context, p credprotect.PreparedAuthentication) (credprotect.Status, error) {
	return s.store.Status(ctx, p)
}
func (s attemptStore) Reserve(ctx context.Context, r credprotect.Request) (credprotect.Submission, error) {
	return s.protection.Reserve(ctx, r)
}

type policyProtection struct {
	Protection
	policy *credprotect.AttemptPolicy
	need   credprotect.Requirement
	window credprotect.AdmissionWindow
}

func (p policyProtection) Reserve(ctx context.Context, r credprotect.Request) (credprotect.Submission, error) {
	return p.policy.Reserve(ctx, r, p.need, p.window)
}
func attemptProtection(store *credprotect.Store, base Protection, need credprotect.Requirement, w credprotect.AdmissionWindow) (Protection, error) {
	policy, e := credprotect.NewAttemptPolicy(attemptStore{store, base})
	if e != nil {
		return nil, e
	}
	return policyProtection{Protection: base, policy: policy, need: need, window: w}, nil
}
