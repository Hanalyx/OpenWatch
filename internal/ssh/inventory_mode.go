package ssh

import (
	"context"
	"errors"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// InventorySudoMode chooses before launch, without decrypting or transmitting.
// Only exact live command evidence can select password mode. RunSudo rechecks
// the profile, policy binding and account at admission and at its fence.
func (c *ProtectedClient) InventorySudoMode(ctx context.Context, s ManifestSelection, l ExecutionLimits, w credprotect.AdmissionWindow, allowPassword bool) (CommandMode, error) {
	if c != nil && c.budget != nil {
		original, err := c.budget.Window()
		if err != nil {
			return "", ownedError(err)
		}
		w = original
	}
	release, err := c.acquire(ctx, w)
	if err != nil {
		return "", err
	}
	defer release()
	admit, cancel, err := w.AdmissionContext(ctx)
	if err != nil {
		return "", ownedError(err)
	}
	defer cancel()
	session, err := c.session(credprotect.RequireActive, w)
	if err != nil {
		return "", ownedError(err)
	}
	if _, err = session.ResolveCommand(admit, s, CommandCached, l); err != nil {
		return "", ownedError(err)
	}
	if !allowPassword || c.use == Liveness {
		return CommandCached, nil
	}
	invocation, err := session.ResolveCommand(admit, s, CommandPassword, l)
	if errors.Is(err, ErrUnsupportedInvocation) {
		return CommandCached, nil
	}
	if err != nil {
		return "", ownedError(err)
	}
	if _, err = session.profile(admit, invocation, false); err != nil {
		if errors.Is(err, credprotect.ErrSudoProfileUnavailable) || errors.Is(err, credprotect.ErrSudoProfileStale) || errors.Is(err, credprotect.ErrSudoEvidenceUnavailable) {
			return CommandCached, nil
		}
		return "", ownedError(err)
	}
	return CommandPassword, nil
}
