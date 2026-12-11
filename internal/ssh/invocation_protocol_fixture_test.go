package ssh

import (
	"context"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
)

// invocationProtocolProtection isolates SSH framing/result tests from issuance.
// It is not durable-admission evidence. Production-store refusal is tested separately.
// Only this test seam maps protocol calls onto SSH reservations in the real store.
type invocationProtocolProtection struct {
	Protection
	session  *SudoCommandSession
	profiles map[uuid.UUID]SudoProfileBinding
}

func (p *invocationProtocolProtection) Reserve(ctx context.Context, r credprotect.Request) (credprotect.Submission, error) {
	if r.Sudo == nil {
		return credprotect.Submission{}, ErrSudoProfile
	}
	d := r.Sudo.Descriptor
	b := SudoProfileBinding{FormatVersion: d.FormatVersion, Digest: d.Digest, HostID: d.HostID, Username: d.Username, Target: d.Target, EvidenceID: "synthetic-profile", ExpiresAt: time.Now().Add(time.Hour), PasswordTries: 1, MaxPAMFailures: 1, InvokingUser: true}
	if provider, ok := p.session.deps.Profiles.(invocationProfiles); ok && provider.alter != nil {
		provider.alter(&b)
	}
	if b.FormatVersion != d.FormatVersion || b.Digest != d.Digest || b.HostID != d.HostID || b.Username != d.Username || b.Target != d.Target || b.EvidenceID == "" || !time.Now().Before(b.ExpiresAt) || b.PasswordTries != 1 || b.MaxPAMFailures != 1 || !b.InvokingUser {
		return credprotect.Submission{}, ErrSudoProfile
	}
	r.Stage = "protocol-fixture"
	r.Sudo = nil
	sub, err := p.Protection.Reserve(ctx, r)
	if err == nil {
		p.profiles[sub.ID] = b
	}
	return sub, err
}
func (p *invocationProtocolProtection) Fence(ctx context.Context, id uuid.UUID, stage credprotect.FenceStage, a credprotect.PreparedAuthentication) error {
	if b, ok := p.profiles[id]; !ok || !time.Now().Before(b.ExpiresAt) {
		return ErrSudoProfile
	}
	return p.Protection.Fence(ctx, id, credprotect.FenceSSHPassword, a)
}
func installInvocationProtocolProtection(s *SudoCommandSession) {
	s.deps.Protection = &invocationProtocolProtection{Protection: s.deps.Protection, session: s, profiles: make(map[uuid.UUID]SudoProfileBinding)}
}

// legacySudoProtocolProtection keeps inherited framing/PAM tests independent
// of durable issuance. It never appears in production composition. Real Store
// refusal of legacy claims has separate coverage.
type legacySudoProtocolProtection struct{ Protection }

func (p legacySudoProtocolProtection) Reserve(ctx context.Context, r credprotect.Request) (credprotect.Submission, error) {
	if r.Stage == "sudo" {
		r.Stage = "legacy-protocol-fixture"
		r.Sudo = nil
	}
	return p.Protection.Reserve(ctx, r)
}
func (p legacySudoProtocolProtection) Fence(ctx context.Context, id uuid.UUID, stage credprotect.FenceStage, a credprotect.PreparedAuthentication) error {
	if stage == credprotect.FenceSudoLaunch || stage == credprotect.FenceSudoPrompt {
		stage = credprotect.FenceSSHPassword
	}
	return p.Protection.Fence(ctx, id, stage, a)
}
