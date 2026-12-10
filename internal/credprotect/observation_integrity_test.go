//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/jackc/pgx/v5"
)

// @spec system-credential-protection
// @ac AC-110
func TestObservationFieldSchemaIntegrity(t *testing.T) {
	t.Run("system-credential-protection/AC-110", func(t *testing.T) {
		f := newFixture(t)
		host := f.host()
		ctx := context.Background()
		for _, q := range []string{`INSERT INTO host_liveness(host_id) VALUES($1)`, `INSERT INTO host_system_info(host_id) VALUES($1)`, `INSERT INTO host_intelligence_state(host_id,snapshot,collected_at) VALUES($1,'{}',now())`, `INSERT INTO host_connection_profile(host_id) VALUES($1)`} {
			if _, err := f.pool.Exec(ctx, q, host); err != nil {
				t.Fatal(err)
			}
		}
		for _, table := range []string{"host_liveness", "host_system_info", "host_intelligence_state", "host_connection_profile"} {
			for _, field := range []string{`null`, `[]`, `{}`, `{"generation":-1}`, `{"generation":1.5}`, `{"generation":"1"}`, `{"generation":9223372036854775808}`} {
				raw := `{"version":1,"fields":{"schedule":` + field + `}}`
				if _, err := f.pool.Exec(ctx, `UPDATE `+pgx.Identifier{table}.Sanitize()+` SET observation_state=$2::jsonb WHERE host_id=$1`, host, raw); err == nil {
					t.Errorf("%s accepted malformed field %s", table, field)
				}
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-110
func TestObservationDowngradeBoundaries(t *testing.T) {
	t.Run("system-credential-protection/AC-110", func(t *testing.T) {
		t.Run("empty_roundtrip", func(t *testing.T) {
			pool := dbtest.FreshPool(t)
			p := legacyMigrationProvider(t, pool)
			legacyMove(t, p, 75)
			legacyMove(t, p, 76)
		})
		for _, kind := range []string{"head", "projection_without_head"} {
			t.Run(kind, func(t *testing.T) {
				f := newFixture(t)
				host := f.host()
				ctx := context.Background()
				p := legacyMigrationProvider(t, f.pool)
				if kind == "head" {
					if _, err := f.store.CaptureObservation(ctx, ObservationSelection{HostID: host, Consumer: ObservationBanner}); err != nil {
						t.Fatal(err)
					}
				} else {
					if _, err := f.pool.Exec(ctx, `INSERT INTO host_liveness(host_id,observation_state) VALUES($1,'{"version":1,"fields":{"banner":{"generation":1}}}')`, host); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := p.DownTo(ctx, 75); err == nil {
					t.Fatal("downgrade discarded retained observation state")
				}
				if version, err := p.GetDBVersion(ctx); err != nil || version != 76 {
					t.Fatal("failed downgrade changed version", version, err)
				}
			})
		}
	})
}
