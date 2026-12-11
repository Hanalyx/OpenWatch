//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"
)

// @spec system-credential-protection
// @ac AC-87
func TestSudoProjectionFieldMatrix(t *testing.T) {
	t.Run("system-credential-protection/AC-87", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := context.Background()
		_, err := sf.f.pool.Exec(ctx, `INSERT INTO host_system_info(host_id,os_name,os_version,os_version_full,os_id,os_id_like,os_pretty_name,platform_identifier,os_family,kernel_name,kernel_release,kernel_version,architecture,hostname,fqdn,selinux_status,apparmor_enabled,category_freshness)
 VALUES($1,'a','a','a','a','a','a','a','a','a','a','a','a','a','a','a',false,'{"os_release":{"status":"ok"},"uname":{"status":"ok"},"hostname":{"status":"ok"},"fqdn":{"status":"ok"},"selinux":{"status":"ok"},"apparmor":{"status":"ok"}}')`, sf.host)
		if err != nil {
			t.Fatal(err)
		}
		for _, col := range []string{"os_name", "os_version", "os_version_full", "os_id", "os_id_like", "os_pretty_name", "platform_identifier", "os_family", "kernel_name", "kernel_release", "kernel_version", "architecture", "hostname", "fqdn", "selinux_status", "apparmor_enabled"} {
			t.Run(col, func(t *testing.T) {
				before := sudoEpoch(t, sf)
				value := any("b")
				if col == "apparmor_enabled" {
					value = true
				}
				err := sf.f.StoreBase().inTx(ctx, func(tx pgx.Tx) error {
					if _, err := tx.Exec(ctx, `SELECT openwatch_sudo_begin_policy_write($1)`, sf.host); err != nil {
						return err
					}
					_, err := tx.Exec(ctx, "UPDATE host_system_info SET "+pgx.Identifier{col}.Sanitize()+"=$2 WHERE host_id=$1", sf.host, value)
					return err
				})
				if err != nil {
					t.Fatal(err)
				}
				if sudoEpoch(t, sf) != before+1 {
					t.Fatal("included field failed to invalidate", col)
				}
			})
		}
		for _, col := range []string{"os_family", "os_version", "architecture", "platform_identifier"} {
			before := sudoEpoch(t, sf)
			if _, err := fixtureMaintenanceExec(ctx, sf.f.pool, "UPDATE hosts SET "+pgx.Identifier{col}.Sanitize()+"='b' WHERE id=$1", sf.host); err != nil {
				t.Fatal(err)
			}
			if sudoEpoch(t, sf) != before+1 {
				t.Fatal("mirror field failed to invalidate", col)
			}
		}
		before := sudoEpoch(t, sf)
		if _, err := sf.f.pool.Exec(ctx, `UPDATE host_system_info SET mem_total_mb=42,disk_total_gb=42,firewall_status='active',collected_at=clock_timestamp() WHERE host_id=$1`, sf.host); err != nil {
			t.Fatal(err)
		}
		if sudoEpoch(t, sf) != before {
			t.Fatal("excluded field invalidated")
		}
	})
}

// @spec system-credential-protection
// @ac AC-88
func TestSudoCanonicalUnknownAndMaps(t *testing.T) {
	t.Run("system-credential-protection/AC-88", func(t *testing.T) {
		sf := newSudoFixture(t)
		ctx := context.Background()
		var same bool
		if err := sf.f.pool.QueryRow(ctx, `SELECT openwatch_sudo_policy_branch('host_intelligence_state','{"snapshot":{},"category_freshness":{"packages":{"status":"ok"}}}')=openwatch_sudo_policy_branch('host_intelligence_state','{"snapshot":{"packages":{}},"category_freshness":{"packages":{"status":"ok"}}}')`).Scan(&same); err != nil || !same {
			t.Fatal("observed empty omitempty maps lost", err)
		}
		if err := sf.f.pool.QueryRow(ctx, `SELECT openwatch_sudo_policy_branch('host_intelligence_state','{"snapshot":{"groups":{"wheel":["b","a","a"]}},"category_freshness":{"groups":{"status":"ok"}}}')=openwatch_sudo_policy_branch('host_intelligence_state','{"snapshot":{"groups":{"wheel":["a","b"]}},"category_freshness":{"groups":{"status":"ok"}}}')`).Scan(&same); err != nil || !same {
			t.Fatal("group set order changed projection", err)
		}
		for _, category := range []string{"users", "groups", "packages", "services", "kernel_release", "config_hashes"} {
			var value any = map[string]any{}
			if category == "kernel_release" {
				value = "6.1"
			}
			if category == "users" {
				value = map[string]any{"ops": map[string]any{"uid": 1000, "locked": false}}
			}
			row := map[string]any{"snapshot": map[string]any{category: value}, "category_freshness": map[string]any{category: map[string]string{"status": "ok"}}}
			if err := sf.f.pool.QueryRow(ctx, `SELECT openwatch_sudo_policy_branch('host_intelligence_state',$1)->$2 IS DISTINCT FROM 'null'::jsonb`, jsonBytes(row), category).Scan(&same); err != nil || !same {
				t.Fatal("valid category became unknown", category, err)
			}
			row["category_freshness"] = map[string]any{category: map[string]string{"status": "stale"}}
			if err := sf.f.pool.QueryRow(ctx, `SELECT openwatch_sudo_policy_branch('host_intelligence_state',$1)->$2 = 'null'::jsonb`, jsonBytes(row), category).Scan(&same); err != nil || !same {
				t.Fatal("stale category certified", category, err)
			}
		}
	})
}
