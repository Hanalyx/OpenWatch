package ssh

import (
	"context"
	"fmt"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// DescribeSudoInvocation checks the sealed catalog entry before exposing its expectation.
func DescribeSudoInvocation(i SudoInvocation) (credprotect.SudoDescriptor, error) {
	if i.session == nil {
		return credprotect.SudoDescriptor{}, ErrInvalidInvocation
	}
	if err := i.session.checkInvocation(i, false); err != nil {
		return credprotect.SudoDescriptor{}, err
	}
	return describeSudo(i, credprotect.SudoCommand), nil
}

// DescribeSudoVerification describes only the dedicated sealed verification entry.
func DescribeSudoVerification(v SudoVerification) (credprotect.SudoDescriptor, error) {
	i := v.invocation
	if i.session == nil {
		return credprotect.SudoDescriptor{}, ErrInvalidInvocation
	}
	if err := i.session.checkInvocation(i, true); err != nil {
		return credprotect.SudoDescriptor{}, err
	}
	return describeSudo(i, credprotect.SudoVerify), nil
}
func describeSudo(i SudoInvocation, p credprotect.SudoPurpose) credprotect.SudoDescriptor {
	mode := "password"
	if i.data.text[12] == "cached" {
		mode = "cached"
	}
	return credprotect.SudoDescriptor{FormatVersion: invocationFormat, Digest: i.Digest(), Purpose: p, HostID: i.session.account.HostID(), Username: i.session.account.Username(), Target: "root", Mode: mode}
}

type storedSudoProfiles struct{ store *credprotect.Store }

// NewStoredSudoProfiles supplies lookup only; it cannot issue trusted evidence.
func NewStoredSudoProfiles(s *credprotect.Store) TrustedSudoProfiles { return storedSudoProfiles{s} }
func (s storedSudoProfiles) resolve(ctx context.Context, i SudoInvocation, d credprotect.SudoDescriptor) (credprotect.SudoProfileReference, error) {
	if s.store == nil {
		return credprotect.SudoProfileReference{}, ErrSudoProfile
	}
	ref, err := s.store.ResolveSudoProfile(ctx, i.session.account, d)
	if err != nil {
		return credprotect.SudoProfileReference{}, fmt.Errorf("%w: %w", ErrSudoProfile, err)
	}
	return ref, nil
}
func (s storedSudoProfiles) Command(ctx context.Context, i SudoInvocation) (CommandProfileEvidence, error) {
	d, err := DescribeSudoInvocation(i)
	if err != nil {
		return CommandProfileEvidence{}, err
	}
	ref, err := s.resolve(ctx, i, d)
	return CommandProfileEvidence{Reference: ref}, err
}
func (s storedSudoProfiles) Verification(ctx context.Context, v SudoVerification) (VerificationProfileEvidence, error) {
	d, err := DescribeSudoVerification(v)
	if err != nil {
		return VerificationProfileEvidence{}, err
	}
	ref, err := s.resolve(ctx, v.invocation, d)
	return VerificationProfileEvidence{Reference: ref}, err
}
