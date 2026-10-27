package ssh

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// Production binding only. The frozen assertions and server fixtures are in
// attempt_baseline_test.go; all policy and ownership comes from production code.
type attemptBridgeClient interface{ Close() error }

func attemptBridgeDial(t *testing.T, ctx context.Context, f *protectedFixture, p credprotect.PreparedAuthentication, o ProtectedOptions) (attemptBridgeClient, ProtectedResult, error) {
	t.Helper()
	deps := connectorDeps(f)
	deps.HostKeyMode = o.Mode
	deps.KnownHosts = o.Store
	c, e := NewProtectedConnector(ctx, deps)
	if e != nil {
		return nil, ProtectedResult{}, e
	}
	w, e := credprotect.NewReadWindow(ctx)
	if e != nil {
		return nil, ProtectedResult{}, e
	}
	client, r, e := c.dialPrepared(ctx, p, o, credprotect.AutomaticSSH, General, w)
	if client == nil {
		return nil, r, e
	}
	return client, r, e
}
func attemptBridgeCommands(t *testing.T, s *SudoCommandSession, f *protectedFixture, p credprotect.PreparedAuthentication, e catalogEntry) func(context.Context, bool) error {
	t.Helper()
	c, err := newProtectedClient(context.Background(), s.client, p.Account(), connectorDeps(f), General)
	if err != nil {
		t.Fatal(err)
	}
	c.sudo.catalog = s.catalog
	t.Cleanup(func() { _ = c.Close() })
	return func(ctx context.Context, _ bool) error {
		w, err := credprotect.NewReadWindow(ctx)
		if err != nil {
			return err
		}
		_, err = c.RunSudo(ctx, selectionOf(e), CommandCached, ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096}, w)
		return err
	}
}
