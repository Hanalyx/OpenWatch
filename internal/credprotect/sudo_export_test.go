package credprotect

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SudoTransportFixture exists only in the test binary for external adapter tests.
type SudoTransportFixture struct {
	Store          *Store
	Account        AccountSnapshot
	Authentication PreparedAuthentication
	Owner          Owner
	Pool           *pgxpool.Pool
	Issue          func(SudoDescriptor) SudoProfileReference
	Revoke         func(SudoProfileReference) error
	Expire         func()
	Snapshot       func() map[string][32]byte
	CommitFault    func(bool) *Store
}

// NewSudoTransportFixture gives one test a Store-local, authenticated fixture source.
func NewSudoTransportFixture(t *testing.T, ip string, port int) SudoTransportFixture {
	t.Helper()
	sf := newSudoFixture(t)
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
		CommitFault: func(committed bool) *Store {
			return New(commitFault{pool: sf.f.pool, afterCommit: committed}, WithClock(sf.f.clock))
		},
	}
}
