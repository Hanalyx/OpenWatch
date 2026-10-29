package observationhint

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

// @spec system-connection-profile
// @ac AC-17
func TestObservationHintsRetainOriginAndOrder(t *testing.T) {
	t.Run("system-connection-profile/AC-17", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		legacy := connprofile.NewStore(pool)
		host := seedHost(t, pool)
		ctx := context.Background()
		credential := uuid.New()
		if _, err := pool.Exec(ctx, `INSERT INTO credentials(id,name,scope,username,auth_method,encrypted_password,is_active,created_by) SELECT $1,'hint-fixture','system','ops','password',decode('01','hex'),true,created_by FROM hosts WHERE id=$2`, credential, host); err != nil {
			t.Fatal(err)
		}
		store := credprotect.New(pool)
		capture := func() credprotect.ObservationOrigin {
			o, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: host, CredentialID: credential, Consumer: credprotect.ObservationCollector})
			if err != nil {
				t.Fatal(err)
			}
			return o
		}
		older, newer := capture(), capture()
		save := func(o credprotect.ObservationOrigin, hints connprofile.Profile) {
			t.Helper()
			if err := store.WithObservationWrite(ctx, o, func(w credprotect.ObservationWrite) error { return MergeObservation(ctx, w, hints) }); err != nil {
				t.Fatal(err)
			}
		}
		save(newer, connprofile.Profile{SSHAuthMethod: connprofile.AuthPassword, SudoMode: connprofile.SudoNopasswd})
		save(older, connprofile.Profile{SSHAuthMethod: connprofile.AuthKey, SudoMode: connprofile.SudoPassword})
		got, err := legacy.Get(ctx, host)
		if err != nil || got.SSHAuthMethod != connprofile.AuthPassword || got.SudoMode != connprofile.SudoNopasswd {
			t.Fatal("old hints replaced newer", got, err)
		}
		stale := capture()
		if _, err = pool.Exec(ctx, `UPDATE hosts SET username='edited' WHERE id=$1`, host); err != nil {
			t.Fatal(err)
		}
		save(stale, connprofile.Profile{SSHAuthMethod: connprofile.AuthKey, SudoMode: connprofile.SudoPassword})
		again, err := legacy.Get(ctx, host)
		if err != nil || again != got {
			t.Fatal("stale hint changed values", again, err)
		}
		var profiles int
		var generation int64
		if err = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM credprotect_sudo_profiles),(observation_state->'fields'->'sudo_hint'->>'generation')::bigint FROM host_connection_profile WHERE host_id=$1`, host).Scan(&profiles, &generation); err != nil {
			t.Fatal(err)
		}
		if profiles != 0 || generation != newer.Provenance().Generation {
			t.Fatal("hint minted evidence or changed watermark", profiles, generation)
		}
	})
}

func seedHost(t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	ctx := context.Background()
	user, host := uuid.New(), uuid.New()
	if _, err := pool.Exec(ctx, `INSERT INTO users(id,username,email,password_hash) VALUES($1,$2,$3,'fixture')`, user, user.String(), user.String()+"@example.com"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'hint-host','192.0.2.10',$2)`, host, user); err != nil {
		t.Fatal(err)
	}
	return host
}
