//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

func refreshAuth(t *testing.T, f *fixture, host, cred uuid.UUID) PreparedAuthentication {
	t.Helper()
	a, err := f.store.PrepareAccount(context.Background(), host, cred)
	if err != nil {
		t.Fatal(err)
	}
	p, err := f.store.PrepareAuthentication(context.Background(), a, SecretPassword, &fixtureKeyring.keyring)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
