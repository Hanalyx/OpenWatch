//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"

	"github.com/google/uuid"
)

// cred creates a password credential through the encryption service.
func (f *fixture) cred(username string) uuid.UUID {
	f.t.Helper()
	id, err := credential.NewService(f.pool).NewCredential(context.Background(), credential.NewParams{Scope: credential.ScopeSystem, Name: "fixture-" + uuid.NewString(), Username: username, AuthMethod: credential.AuthPassword, Password: "fixture-password-1", CreatedBy: f.user})
	if err != nil {
		f.t.Fatal(err)
	}
	return id
}

// pw is a password identified under the fixture keyring's current key,
// with an arbitrary identifier n.
func pw(n byte) Secret { return fixturePassword(n) }

func (f *fixture) req(cred, host uuid.UUID, s Secret, kind Kind) fixtureRequest {
	return fixtureRequest{CredentialID: cred, HostID: host, Secret: s, Kind: kind, Stage: "ssh", Owner: owner,
		TTL: 5 * time.Minute}
}

// reserve reserves and fails the test on refusal.
func (f *fixture) reserve(cred, host uuid.UUID, s Secret, kind Kind) Submission {
	f.t.Helper()
	sub, err := f.store.Reserve(context.Background(), f.req(cred, host, s, kind))
	if err != nil {
		f.t.Fatalf("reserve %s: %v", kind, err)
	}
	return sub
}

func (f *fixture) settle(id uuid.UUID, o Outcome) Result {
	f.t.Helper()
	res, err := f.store.Settle(context.Background(), id, o)
	if err != nil {
		f.t.Fatalf("settle %s: %v", o, err)
	}
	return res
}

// activate takes a new secret through its automatic verification on the
// identity cred resolves to on host, leaving it ACTIVE there.
func (f *fixture) activate(cred, host uuid.UUID, s Secret) {
	f.t.Helper()
	sub := f.reserve(cred, host, s, KindVerification)
	if res := f.settle(sub.ID, OutcomeVerified); res.Recovery == uuid.Nil {
		f.t.Fatalf("activate: no recovery on an exact match")
	}
	f.wantMode(cred, host, s, ModeActive)
}

func (f *fixture) identity(cred, host uuid.UUID) uuid.UUID {
	f.t.Helper()
	id, err := f.store.Resolve(context.Background(), cred, host)
	if err != nil {
		f.t.Fatalf("resolve: %v", err)
	}
	return id
}

func (f *fixture) status(cred, host uuid.UUID, s Secret) Status {
	f.t.Helper()
	st, err := f.store.Status(context.Background(), cred, host, s)
	if err != nil {
		f.t.Fatalf("status: %v", err)
	}
	return st
}

func (f *fixture) mode(cred, host uuid.UUID, s Secret) Mode {
	f.t.Helper()
	return f.status(cred, host, s).Mode
}

// request asks for verification of s for cred's attempts on host.
func (f *fixture) request(cred, host uuid.UUID, s Secret) error {
	_, err := f.store.RequestVerification(context.Background(), cred, host, s, f.user)
	return err
}

// classify classifies cred, failing the test on refusal.
func (f *fixture) classify(cred uuid.UUID, to Target) {
	f.t.Helper()
	if err := f.store.Classify(context.Background(), cred, to); err != nil {
		f.t.Fatalf("classify %s: %v", to.Scope, err)
	}
}

// localCred is a credential for username classified local.
func (f *fixture) localCred(username string) uuid.UUID {
	f.t.Helper()
	c := f.cred(username)
	f.classify(c, Target{Scope: ScopeLocal})
	return c
}

// confirm confirms (host, username) as a local account.
func (f *fixture) confirm(host uuid.UUID, username string) {
	f.t.Helper()
	if err := f.store.ConfirmLocal(context.Background(), host, username, f.user, "inventory: local account"); err != nil {
		f.t.Fatalf("confirm local: %v", err)
	}
}

// directory creates a directory identity and checks its admission.
func (f *fixture) directory(name, username string, want Admission) uuid.UUID {
	f.t.Helper()
	id, adm, err := f.store.CreateDirectory(context.Background(), name, username)
	if err != nil {
		f.t.Fatalf("create directory: %v", err)
	}
	if adm != want {
		f.t.Fatalf("directory %s is %s, want %s", name, adm, want)
	}
	return id
}

// dirCred is a credential for username classified to directory d.
func (f *fixture) dirCred(username string, d uuid.UUID) uuid.UUID {
	f.t.Helper()
	c := f.cred(username)
	f.classify(c, Target{Scope: ScopeDirectory, Directory: d})
	return c
}

func (f *fixture) wantMode(cred, host uuid.UUID, s Secret, want Mode) {
	f.t.Helper()
	if got := f.mode(cred, host, s); got != want {
		f.t.Fatalf("mode = %s, want %s", got, want)
	}
}

func (f *fixture) wantRefused(err, want error) {
	f.t.Helper()
	if !errors.Is(err, want) {
		f.t.Fatalf("err = %v, want %v", err, want)
	}
}

func (f *fixture) count(query string, args ...any) int {
	f.t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		f.t.Fatalf("count: %v", err)
	}
	return n
}

// block puts a block on P on the identity cred resolves to on host, by a
// rejected ordinary submission after activation.
func (f *fixture) block(cred, host uuid.UUID, s Secret) uuid.UUID {
	f.t.Helper()
	if f.mode(cred, host, s) != ModeActive {
		f.activate(cred, host, s)
	}
	sub := f.reserve(cred, host, s, KindOrdinary)
	res := f.settle(sub.ID, OutcomeRejected)
	if len(res.Blocks) != 1 {
		f.t.Fatalf("block: %d blocks", len(res.Blocks))
	}
	return res.Blocks[0]
}

// fresh is a fence read that finds c.
func fresh(c Current) func(context.Context, Reader) (Current, error) {
	return func(context.Context, Reader) (Current, error) { return c, nil }
}

func (f *fixture) reserveSudo(c, h uuid.UUID, secret Secret, k Kind) Submission {
	f.t.Helper()
	r := f.req(c, h, secret, k)
	r.Stage = "sudo"
	sub, err := f.store.Reserve(context.Background(), r)
	if err != nil {
		f.t.Fatal(err)
	}
	return sub
}
