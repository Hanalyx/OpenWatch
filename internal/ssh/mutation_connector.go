package ssh

import (
	"context"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// MutationConnectRequest cannot carry a credential or replacement endpoint.
type MutationConnectRequest struct {
	Origin           credprotect.ObservationOrigin
	HandshakeTimeout time.Duration
}
type mutationOwnedBudget struct{ *credprotect.MutationBudget }

func (b mutationOwnedBudget) Window() (credprotect.AdmissionWindow, error) { return b.CommandWindow() }

// ConnectMutation uses the original pre-entry window for login and retains the
// command window and shared recording ledger on its exclusively owned client.
func (c *ProtectedConnector) ConnectMutation(ctx context.Context, r MutationConnectRequest, b *credprotect.MutationBudget) (*ProtectedClient, ConnectReport, error) {
	var report ConnectReport
	if c == nil || !validProtectedDependencies(c.deps) || ctx == nil || b == nil || r.HandshakeTimeout <= 0 || r.HandshakeTimeout > 10*time.Second {
		return nil, report, ownedError(credprotect.ErrInvalid)
	}
	if r.Origin.Consumer() != credprotect.ObservationKensaApply && r.Origin.Consumer() != credprotect.ObservationKensaRollback {
		return nil, report, ownedError(credprotect.ErrInvalid)
	}
	w, e := b.PreEntryWindow()
	if e != nil {
		return nil, report, ownedError(e)
	}
	return c.connectOrigin(ctx, InventoryConnectRequest{Origin: r.Origin, Use: General, HandshakeTimeout: r.HandshakeTimeout}, mutationOwnedBudget{b}, w)
}
