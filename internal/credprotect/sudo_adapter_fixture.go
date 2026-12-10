//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SudoAdapterFixture adds scoped controls to the authenticated test issuer.
// It is compiled only in fixture-tagged test builds, never a service binary.
type SudoAdapterFixture struct {
	Keyring fingerprint.Keyring
	SudoTransportFixture
	WithdrawSource        func()
	UseDatabase           func(TxBeginner)
	OtherAccountReference func(SudoDescriptor) SudoProfileReference
	ValidationCalls       func() int32
	UseDatabaseTime       func()
	ForeignStoreReference func(SudoDescriptor) SudoProfileReference
}

// NewSudoAdapterFixture never registers a production evidence source.
func NewSudoAdapterFixture(t *testing.T, ip string, port int) SudoAdapterFixture {
	t.Helper()
	sf := newSudoFixture(t)
	ctx := context.Background()
	if _, err := sf.f.pool.Exec(ctx, `UPDATE hosts SET ip_address=$2::inet,port=$3 WHERE id=$1`, sf.host, ip, port); err != nil {
		t.Fatal(err)
	}
	sf.auth = refreshAuth(t, sf.f, sf.host, sf.auth.Account().credential)
	var calls atomic.Int32
	verify := sf.issuer.source.verify
	sf.issuer.source.verify = func(ctx context.Context, raw []byte, c SudoValidationContext) (sudoReceipt, error) {
		calls.Add(1)
		return verify(ctx, raw, c)
	}
	base := SudoTransportFixture{Store: sf.f.StoreBase(), Account: sf.auth.Account(), Authentication: sf.auth, Owner: owner, Pool: sf.f.pool,
		Issue: func(d SudoDescriptor) SudoProfileReference { sf.descriptor = d; return sf.issue(t) },
		Revoke: func(ref SudoProfileReference) error {
			return NewSudoProfileAdministrator(sf.f.StoreBase()).Revoke(ctx, ref.id, SudoEvidenceActor{sf.f.user, newID(), "adapter fixture revocation"})
		},
		Expire: func() { sf.f.clock.Advance(2 * time.Hour) }, Snapshot: func() map[string][32]byte { return sudoAcceptanceSnapshot(t, sf.f) },
		CommitFault: func(committed bool) *Store {
			return New(commitFault{pool: sf.f.pool, afterCommit: committed}, WithClock(sf.f.clock))
		},
	}
	return SudoAdapterFixture{SudoTransportFixture: base, Keyring: *sf.auth.value.ring,
		WithdrawSource: func() { sf.f.StoreBase().sudoSources = nil },
		UseDatabase:    func(db TxBeginner) { sf.f.StoreBase().db = db },
		OtherAccountReference: func(d SudoDescriptor) SudoProfileReference {
			h := sf.f.host()
			auth := accountAuth(t, sf.f, h, "other-adapter-account", "other-adapter-fixture-password")
			d.HostID = h
			d.Username = auth.Account().Username()
			c, err := sf.issuer.Begin(ctx, SudoValidationRequest{Account: auth.Account(), Descriptor: d, Actor: SudoEvidenceActor{sf.f.user, newID(), "other adapter account"}})
			if err != nil {
				t.Fatal(err)
			}
			ref, err := sf.issuer.Commit(ctx, c, sf.artifact(c))
			if err != nil {
				t.Fatal(err)
			}
			return ref
		}, UseDatabaseTime: func() { sf.f.StoreBase().clock = nil },
		ForeignStoreReference: func(d SudoDescriptor) SudoProfileReference {
			other := New(sf.f.pool, WithClock(sf.f.clock))
			other.sudoSources = sf.f.StoreBase().sudoSources
			issuer, err := NewSudoEvidenceIssuer(other, SudoEvidenceSource{sf.issuer.source})
			if err != nil {
				t.Fatal(err)
			}
			c, err := issuer.Begin(ctx, SudoValidationRequest{Account: sf.auth.Account(), Descriptor: d, Actor: SudoEvidenceActor{sf.f.user, newID(), "foreign store fixture"}})
			if err != nil {
				t.Fatal(err)
			}
			ref, err := issuer.Commit(ctx, c, sf.artifact(c))
			if err != nil {
				t.Fatal(err)
			}
			return ref
		}, ValidationCalls: calls.Load,
	}
}

// AdapterOneConnection configures a fresh operation pool without extra readers.
func AdapterOneConnection(t *testing.T, f SudoAdapterFixture) *pgxpool.Pool {
	t.Helper()
	cfg := f.Pool.Config().Copy()
	cfg.MaxConns = 1
	cfg.MinConns = 0
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	f.UseDatabase(pool)
	return pool
}
