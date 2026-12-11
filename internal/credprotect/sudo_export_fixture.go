//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SudoTransportFixture exists only in fixture-tagged test builds, for the
// adapter acceptance tests in package acceptance.
type SudoTransportFixture struct {
	Store              *Store
	Account            AccountSnapshot
	Authentication     PreparedAuthentication
	Owner              Owner
	Pool               *pgxpool.Pool
	Issue              func(SudoDescriptor) SudoProfileReference
	Revoke             func(SudoProfileReference) error
	Expire             func()
	Snapshot           func() map[string][32]byte
	CommitFault        func(bool) *Store
	ObservationProcess func(TxBeginner) *Process
}

// NewSudoTransportFixture gives one test a Store-local, authenticated fixture source.
func NewSudoTransportFixture(t *testing.T, ip string, port int) SudoTransportFixture {
	return newSudoTransportFixture(t, ip, port, "")
}

// NewKensaKeyTransportFixture adds a synthetic key before evidence is issued.
// It remains confined to fixture-tagged test builds.
func NewKensaKeyTransportFixture(t *testing.T, ip string, port int, key string) SudoTransportFixture {
	return newSudoTransportFixture(t, ip, port, key)
}

func newSudoTransportFixture(t *testing.T, ip string, port int, key string) SudoTransportFixture {
	t.Helper()
	sf := newSudoFixture(t)
	if key != "" {
		method := credential.AuthBoth
		if _, err := credential.NewService(sf.f.pool).Update(context.Background(), credential.UpdateParams{ID: sf.auth.Account().CredentialID(), AuthMethod: &method, PrivateKey: &key}); err != nil {
			t.Fatal(err)
		}
	}

	if _, err := sf.f.pool.Exec(context.Background(), `UPDATE hosts SET ip_address=$2::inet,port=$3 WHERE id=$1`, sf.host, ip, port); err != nil {
		t.Fatal(err)
	}
	auth := refreshAuth(t, sf.f, sf.host, sf.auth.Account().credential)
	sf.auth = auth
	return SudoTransportFixture{Store: sf.f.StoreBase(), Account: auth.Account(), Authentication: auth, Owner: owner, Pool: sf.f.pool,
		Issue: func(d SudoDescriptor) SudoProfileReference { sf.descriptor = d; return sf.issue(t) },
		Revoke: func(r SudoProfileReference) error {
			return NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(context.Background(), r.id, SudoEvidenceActor{sf.f.user, uuid.New(), "adapter fixture revocation"})
		},
		Expire: func() { sf.f.clock.Advance(time.Hour) },
		Snapshot: func() map[string][32]byte {
			return sudoAcceptanceSnapshot(t, sf.f)
		},
		ObservationProcess: func(db TxBeginner) *Process {
			store := New(db, WithClock(sf.f.clock), WithProcesses(sf.f.procs))
			// Test-only authenticated source registry matches the fixture issuer.
			// Production processes retain only their compiled trusted sources.
			store.sudoSources = sf.f.StoreBase().sudoSources
			p, err := startProcess(context.Background(), store, fixtureKeyring.wrapper, make(chan time.Time))
			if p != nil {
				t.Cleanup(p.Close)
			}
			if err != nil {
				t.Fatal(err)
			}
			return p
		},
		CommitFault: func(committed bool) *Store {
			return New(commitFault{pool: sf.f.pool, afterCommit: committed}, WithClock(sf.f.clock))
		},
	}
}
