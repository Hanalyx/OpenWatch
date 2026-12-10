//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/Hanalyx/openwatch/internal/connprofile"
)

// @spec system-credential-protection
// @ac AC-95
func TestSudoPreexistingProjection(t *testing.T) {
	t.Run("system-credential-protection/AC-95", func(t *testing.T) {
		for _, entry := range []string{"begin", "writer"} {
			t.Run(entry, func(t *testing.T) {
				sf := newSudoFixture(t)
				ctx := context.Background()
				source, err := os.ReadFile("../db/migrations/0075_sudo_profiles.sql")
				if err != nil {
					t.Fatal(err)
				}
				up, down, ok := strings.Cut(string(source), "-- +goose Down")
				if !ok {
					t.Fatal("missing rollback")
				}
				tx, err := sf.f.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				restoreMutation := fixtureEmptyMutationMigration(t, ctx, tx)
				if _, err = tx.Exec(ctx, down); err != nil {
					t.Fatal(err)
				}
				statements := []string{
					`UPDATE hosts SET os_family='rhel',architecture='x86_64' WHERE id=$1`,
					`INSERT INTO host_system_info(host_id,os_name,os_id,category_freshness) VALUES($1,'Rocky','rocky','{"os_release":{"status":"ok"}}')`,
					`INSERT INTO host_intelligence_state(host_id,snapshot,collected_at,category_freshness) VALUES($1,'{"packages":{"sudo":"1"},"groups":{"wheel":["b","a"]}}',now(),'{"packages":{"status":"ok"},"groups":{"status":"ok"}}')`,
					`INSERT INTO host_connection_profile(host_id,sudo_mode) VALUES($1,'password')`,
				}
				for _, sql := range statements {
					if _, err = tx.Exec(ctx, sql, sf.host); err != nil {
						t.Fatal(err)
					}
				}
				if _, err = tx.Exec(ctx, up); err != nil {
					t.Fatal(err)
				}
				restoreMutation()
				store := New(tx, WithClock(sf.f.clock))
				store.sudoSources = sf.f.StoreBase().sudoSources
				issuer, err := NewSudoEvidenceIssuer(store, SudoEvidenceSource{sf.issuer.source})
				if err != nil {
					t.Fatal(err)
				}
				if entry == "begin" {
					if _, err = issuer.Begin(ctx, SudoValidationRequest{Account: sf.auth.Account(), Descriptor: sf.descriptor, Actor: SudoEvidenceActor{sf.f.user, newID(), "first baseline"}}); err != nil {
						t.Fatal(err)
					}
				} else {
					if err = connprofile.Upsert(ctx, tx, sf.host, connprofile.AuthUnknown, connprofile.SudoPassword); err != nil {
						t.Fatal(err)
					}
				}
				var epoch int64
				var same bool
				var projection []byte
				if err = tx.QueryRow(ctx, `SELECT epoch,projection=openwatch_sudo_projection(host_id),projection FROM credprotect_sudo_host_policy WHERE host_id=$1`, sf.host).Scan(&epoch, &same, &projection); err != nil || epoch != 1 || !same {
					t.Fatalf("initialization %d %t %s %v", epoch, same, projection, err)
				}
				var shape map[string]any
				if json.Unmarshal(projection, &shape) != nil || len(shape) != 4 {
					t.Fatal("incomplete source baseline")
				}
				if err = connprofile.Upsert(ctx, tx, sf.host, connprofile.AuthUnknown, connprofile.SudoPassword); err != nil {
					t.Fatal(err)
				}
				if err = connprofile.Upsert(ctx, tx, sf.host, connprofile.AuthUnknown, connprofile.SudoNopasswd); err != nil {
					t.Fatal(err)
				}
				if err = tx.QueryRow(ctx, `SELECT epoch,projection=openwatch_sudo_projection(host_id) FROM credprotect_sudo_host_policy WHERE host_id=$1`, sf.host).Scan(&epoch, &same); err != nil || epoch != 2 || !same {
					t.Fatal("first change failed from actual baseline", epoch, same, err)
				}
				if _, err = tx.Exec(ctx, `UPDATE credprotect_sudo_host_policy SET projection='{}' WHERE host_id=$1`, sf.host); err == nil {
					t.Fatal("silent rebuild allowed")
				}
				_ = tx.Rollback(ctx)
				var n int
				if err = sf.f.pool.QueryRow(ctx, `SELECT count(*) FROM credprotect_sudo_host_policy`).Scan(&n); err != nil || n != 0 {
					t.Fatal("rollback left baseline", err)
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-93
func TestSudoConcurrentFirstCreators(t *testing.T) {
	t.Run("system-credential-protection/AC-93", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := context.Background()
		errs := make(chan error, 8)
		var wg sync.WaitGroup
		for n := 0; n < 8; n++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := sf.issuer.Begin(ctx, SudoValidationRequest{Account: sf.auth.Account(), Descriptor: sf.descriptor, Actor: SudoEvidenceActor{sf.f.user, newID(), "concurrent first"}})
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		for err := range errs {
			if err != nil {
				t.Fatal(err)
			}
		}
		if sudoCount(t, sf.f, "credprotect_sudo_host_policy") != 1 || sudoCount(t, sf.f, "credprotect_sudo_account_gates") != 1 || sudoCount(t, sf.f, "credprotect_sudo_policy_events") != 0 || sudoEpoch(t, sf) != 1 {
			t.Fatal("first creators diverged")
		}
	})
}
