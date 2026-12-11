//go:build openwatch_adapter_fixture

package ssh

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

type attemptStartWindow struct {
	value  any
	expire func()
}

func attemptNewStartWindow(t *testing.T) attemptStartWindow {
	w, expire := credprotect.NewAdapterFixtureWindow(t, context.Background())
	return attemptStartWindow{value: w, expire: expire}
}
func attemptStartBridgeDial(t *testing.T, ctx context.Context, f *protectedFixture, p credprotect.PreparedAuthentication, o ProtectedOptions, window attemptStartWindow) (attemptBridgeClient, ProtectedResult, error) {
	t.Helper()
	deps := connectorDeps(f)
	deps.HostKeyMode = o.Mode
	deps.KnownHosts = o.Store
	c, e := NewProtectedConnector(ctx, deps)
	if e != nil {
		return nil, ProtectedResult{}, e
	}
	client, r, e := c.dialPrepared(ctx, p, o, credprotect.AutomaticSSH, General, window.value.(credprotect.AdmissionWindow))
	if client == nil {
		return nil, r, e
	}
	return client, r, e
}
