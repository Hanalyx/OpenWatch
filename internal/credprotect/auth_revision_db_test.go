//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"fmt"
	"sync"
	"testing"
)

// @spec system-credential-protection
// @ac AC-66
func TestAccountRevisionGuard(t *testing.T) {
	t.Run("system-credential-protection/AC-66", func(t *testing.T) {
		f := newFixture(t)
		h, c := f.host(), f.cred("ops")
		ctx := context.Background()
		for _, item := range []struct {
			table string
			id    any
		}{{"hosts", h}, {"credentials", c}} {
			_, err := f.pool.Exec(ctx, "UPDATE "+item.table+" SET auth_revision=auth_revision+1 WHERE id=$1", item.id)
			if err == nil {
				t.Errorf("%s accepts a caller-owned revision rewrite", item.table)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-65
func TestAccountRevisionChanges(t *testing.T) {
	t.Run("system-credential-protection/AC-65", func(t *testing.T) {
		f := newFixture(t)
		h, c := f.host(), f.cred("ops")
		ctx := context.Background()
		for _, item := range []struct {
			table string
			id    any
			field string
		}{{"hosts", h, "username"}, {"credentials", c, "username"}} {
			if _, err := f.pool.Exec(ctx, "UPDATE "+item.table+" SET "+item.field+"='changed' WHERE id=$1", item.id); err != nil {
				t.Fatal(err)
			}
			var revision int64
			if err := f.pool.QueryRow(ctx, "SELECT auth_revision FROM "+item.table+" WHERE id=$1", item.id).Scan(&revision); err != nil {
				t.Fatal(err)
			}
			if revision != 2 {
				t.Errorf("%s auth edit revision=%d, want 2", item.table, revision)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-65
func TestAccountRevisionFieldMatrix(t *testing.T) {
	t.Run("system-credential-protection/AC-65", func(t *testing.T) {
		for _, item := range []struct {
			table, set string
			bump       int64
		}{
			{"hosts", "hostname=hostname||'-changed'", 1},
			{"hosts", "ip_address='192.0.2.11'::inet", 1},
			{"hosts", "port=2222", 1},
			{"hosts", "username=''", 1},
			{"hosts", "username='Override'", 1},
			{"hosts", "deleted_at=clock_timestamp()", 1},
			{"hosts", "display_name='display',description='note',environment='test',tags=ARRAY['test'],group_id=gen_random_uuid(),updated_at=clock_timestamp()", 0},
			{"hosts", "target_framework='test',maintenance_mode=true,os_family='rhel',os_version='9',architecture='x86_64',platform_identifier='test',os_discovered_at=clock_timestamp()", 0},
			{"hosts", "hostname=hostname,ip_address=ip_address,port=port,username=username,deleted_at=deleted_at", 0},
			{"credentials", "username='changed'", 1},
			{"credentials", "encrypted_password=encrypted_password||'\\x00'::bytea", 1},
			{"credentials", "encrypted_private_key='\\x01'::bytea", 1},
			{"credentials", "encrypted_private_key_passphrase='\\x02'::bytea", 1},
			{"credentials", "auth_method='both',encrypted_private_key='\\x01'::bytea", 1},
			{"credentials", "is_active=false", 1},
			{"credentials", "name=name||'-changed',description='note',updated_at=clock_timestamp(),ssh_key_fingerprint='metadata',ssh_key_type='ed25519',ssh_key_bits=256,ssh_key_comment='comment'", 0},
			{"credentials", "username=username,auth_method=auth_method,encrypted_password=encrypted_password,is_active=is_active,scope=scope,scope_id=scope_id", 0},
		} {
			t.Run(item.table+"/"+item.set, func(t *testing.T) {
				f := newFixture(t)
				id := f.host()
				if item.table == "credentials" {
					id = f.cred("ops")
				}
				if _, err := fixtureMaintenanceExec(context.Background(), f.pool, "UPDATE "+item.table+" SET "+item.set+" WHERE id=$1", id); err != nil {
					t.Fatal(err)
				}
				var got int64
				if err := f.pool.QueryRow(context.Background(), "SELECT auth_revision FROM "+item.table+" WHERE id=$1", id).Scan(&got); err != nil {
					t.Fatal(err)
				}
				if got != 1+item.bump {
					t.Fatalf("revision=%d want %d", got, 1+item.bump)
				}
			})
		}
		t.Run("scope and scope ID", func(t *testing.T) {
			f := newFixture(t)
			c, h1, h2 := f.cred("ops"), f.host(), f.host()
			ctx := context.Background()
			if _, err := f.pool.Exec(ctx, `UPDATE credentials SET scope='host',scope_id=$2 WHERE id=$1`, c, h1); err != nil {
				t.Fatal(err)
			}
			if _, err := f.pool.Exec(ctx, `UPDATE credentials SET scope_id=$2 WHERE id=$1`, c, h2); err != nil {
				t.Fatal(err)
			}
			var got int64
			if err := f.pool.QueryRow(ctx, `SELECT auth_revision FROM credentials WHERE id=$1`, c).Scan(&got); err != nil || got != 3 {
				t.Fatalf("scope revision=%d err=%v", got, err)
			}
		})
	})
}

// @spec system-credential-protection
// @ac AC-66
func TestAccountRevisionOwnershipAndRollback(t *testing.T) {
	t.Run("system-credential-protection/AC-66", func(t *testing.T) {
		for _, table := range []string{"hosts", "credentials"} {
			t.Run(table, func(t *testing.T) {
				f := newFixture(t)
				id := f.host()
				if table == "credentials" {
					id = f.cred("ops")
				}
				ctx := context.Background()
				for _, set := range []string{"auth_revision=2", "auth_revision=2,username='edit'", "id=gen_random_uuid()", "auth_revision=0", "auth_revision=NULL"} {
					if _, err := f.pool.Exec(ctx, "UPDATE "+table+" SET "+set+" WHERE id=$1", id); err == nil {
						t.Errorf("manual counter/ID write accepted: %s", set)
					}
				}
				tx, err := f.pool.Begin(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := tx.Exec(ctx, "UPDATE "+table+" SET username='rolled-back' WHERE id=$1", id); err != nil {
					t.Fatal(err)
				}
				if err := tx.Rollback(ctx); err != nil {
					t.Fatal(err)
				}
				var got int64
				if err := f.pool.QueryRow(ctx, "SELECT auth_revision FROM "+table+" WHERE id=$1", id).Scan(&got); err != nil || got != 1 {
					t.Fatalf("rollback revision=%d err=%v", got, err)
				}
				// Only isolated test setup bypasses the trigger to reach the overflow boundary.
				if _, err := f.pool.Exec(ctx, "ALTER TABLE "+table+" DISABLE TRIGGER "+table+"_auth_revision_guard"); err != nil {
					t.Fatal(err)
				}
				_, setErr := f.pool.Exec(ctx, "UPDATE "+table+" SET auth_revision=9223372036854775807 WHERE id=$1", id)
				_, enableErr := f.pool.Exec(ctx, "ALTER TABLE "+table+" ENABLE TRIGGER "+table+"_auth_revision_guard")
				if setErr != nil || enableErr != nil {
					t.Fatalf("overflow setup: %v %v", setErr, enableErr)
				}
				if _, err := f.pool.Exec(ctx, "UPDATE "+table+" SET username='overflow' WHERE id=$1", id); err == nil {
					t.Fatal("revision overflow accepted")
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-66
func TestAccountRevisionInitialAndConcurrent(t *testing.T) {
	t.Run("system-credential-protection/AC-66", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		for _, table := range []string{"hosts", "credentials"} {
			id := f.host()
			if table == "credentials" {
				id = f.cred("ops")
			}
			// Copying a valid row with a caller-selected initial counter must fail.
			var q string
			if table == "hosts" {
				q = `INSERT INTO hosts(id,hostname,ip_address,created_by,auth_revision) SELECT gen_random_uuid(),hostname||'-copy',ip_address,created_by,2 FROM hosts WHERE id=$1`
			} else {
				q = `INSERT INTO credentials(id,name,scope,username,auth_method,encrypted_password,created_by,auth_revision) SELECT gen_random_uuid(),name||'-copy',scope,username,auth_method,encrypted_password,created_by,2 FROM credentials WHERE id=$1`
			}
			if _, err := f.pool.Exec(ctx, q, id); err == nil {
				t.Fatal("caller selected initial revision")
			}
			var wg sync.WaitGroup
			errs := make(chan error, 8)
			for i := range 8 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, err := f.pool.Exec(ctx, "UPDATE "+table+" SET username=$2 WHERE id=$1", id, fmt.Sprintf("concurrent-%d", i))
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
			var rev int64
			if err := f.pool.QueryRow(ctx, "SELECT auth_revision FROM "+table+" WHERE id=$1", id).Scan(&rev); err != nil || rev != 9 {
				t.Fatalf("lost revision: %d %v", rev, err)
			}
		}
	})
}
