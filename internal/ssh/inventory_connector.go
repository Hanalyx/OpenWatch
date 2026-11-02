package ssh

import (
	"context"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// InventoryConnectRequest retains the same origin from capture through save.
type InventoryConnectRequest struct {
	Origin           credprotect.ObservationOrigin
	Use              ConnectionUse
	HandshakeTimeout time.Duration
}

// ConnectInventory chooses login from the captured account, without resolving
// a second credential. Both legs consume one action and recording budget.
func (c *ProtectedConnector) ConnectInventory(ctx context.Context, r InventoryConnectRequest, b *credprotect.ReadBudget) (*ProtectedClient, ConnectReport, error) {
	var report ConnectReport
	if c == nil || !validProtectedDependencies(c.deps) || b == nil || ctx == nil || r.HandshakeTimeout <= 0 || r.HandshakeTimeout > 10*time.Second {
		return nil, report, ownedError(credprotect.ErrInvalid)
	}
	consumer := r.Origin.Consumer()
	if r.Use == Liveness && consumer != credprotect.ObservationScheduled || r.Use == General && consumer != credprotect.ObservationDiscovery && consumer != credprotect.ObservationCollector && consumer != credprotect.ObservationKensaScan && consumer != credprotect.ObservationKensaPreview || r.Use != General && r.Use != Liveness {
		return nil, report, ownedError(credprotect.ErrInvalid)
	}
	w, e := b.Window()
	if e != nil {
		return nil, report, ownedError(e)
	}
	return c.connectOrigin(ctx, r, b, w)
}

func (c *ProtectedConnector) connectOrigin(ctx context.Context, r InventoryConnectRequest, b ownedBudget, w credprotect.AdmissionWindow) (*ProtectedClient, ConnectReport, error) {
	var report ConnectReport
	a, e := c.deps.Store.ObservationAccount(r.Origin)
	if e != nil {
		return nil, report, ownedError(e)
	}
	linked, stop := context.WithCancel(ctx)
	defer stop()
	parentStop := context.AfterFunc(b.WorkContext(), stop)
	defer parentStop()
	action, cancel := context.WithTimeout(linked, r.HandshakeTimeout)
	defer cancel()
	action = withRecordingBudget(action, b)
	admit, done, e := w.AdmissionContext(action)
	if e != nil {
		return nil, report, ownedError(e)
	}
	defer done()
	methods, e := c.deps.Store.AuthenticationMethods(admit, a)
	if e != nil {
		return nil, report, ownedError(e)
	}
	choice := PasswordOnly
	if methods.Key {
		choice = KeyOnly
		if methods.Password {
			choice = KeyThenActivePassword
		}
	} else if !methods.Password {
		return nil, report, ownedError(credprotect.ErrInvalid)
	}
	return c.connectAccount(action, admit, a, ConnectRequest{HostID: a.HostID(), CredentialID: a.CredentialID(), Login: choice, Use: r.Use, HandshakeTimeout: r.HandshakeTimeout}, w)
}
