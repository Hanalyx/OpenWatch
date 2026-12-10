//go:build openwatch_adapter_fixture

package acceptance

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func migrationWriterSeed(t *testing.T, w *actualWriter, known bool) []byte {
	t.Helper()
	ctx := writerCtx(t)
	db := stdlib.OpenDBFromPool(w.pool)
	t.Cleanup(func() { _ = db.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS())
	if err != nil {
		t.Fatal(err)
	}
	currentVersion, err := p.GetDBVersion(ctx)
	if err != nil || currentVersion < 75 {
		t.Fatal("fixture must start at the current migrated schema", currentVersion, err)
	}
	if _, err := p.DownTo(ctx, 74); err != nil {
		t.Fatal("real migration down to legacy schema", err)
	}
	for _, q := range []string{
		`UPDATE hosts SET os_family='rhel',os_version='1',architecture='x86_64',platform_identifier='platform:el9' WHERE id=$1`,
		`INSERT INTO host_system_info(host_id,os_name,os_version,os_version_full,os_id,os_pretty_name,platform_identifier,os_family,architecture,apparmor_enabled,category_freshness) VALUES($1,'RHEL','1','1','rhel','RHEL','platform:el9','rhel','x86_64',false,'{"os_release":{"status":"ok"},"apparmor":{"status":"ok"}}')`,
		`INSERT INTO host_intelligence_state(host_id,snapshot,collected_at,category_freshness) VALUES($1,'{"packages":{"sudo":"1"}}',clock_timestamp(),'{"packages":{"status":"ok"}}')`,
		`INSERT INTO host_connection_profile(host_id,sudo_mode) VALUES($1,'password')`,
	} {
		writerExec(t, w.pool, q, w.f.Account.HostID())
	}
	if !known {
		for _, q := range []string{
			`UPDATE hosts SET os_family=NULL,os_version=NULL,architecture=NULL,platform_identifier=NULL WHERE id=$1`,
			`UPDATE host_system_info SET category_freshness='{}',os_name=NULL,os_version=NULL,os_version_full=NULL,os_id=NULL,os_pretty_name=NULL,platform_identifier=NULL,os_family=NULL,architecture=NULL,apparmor_enabled=NULL WHERE host_id=$1`,
			`UPDATE host_intelligence_state SET category_freshness='{}' WHERE host_id=$1`,
			`UPDATE host_connection_profile SET sudo_mode=NULL WHERE host_id=$1`,
		} {
			writerExec(t, w.pool, q, w.f.Account.HostID())
		}
	}
	// Snapshot every legacy table visible through the fixture before upgrade.
	// The new sudo tables do not exist yet, so only the source subset is kept.
	sources := map[string]string{}
	for _, table := range []string{"hosts", "host_system_info", "host_intelligence_state", "host_connection_profile", "credentials"} {
		var raw string
		if err := w.pool.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]')::text FROM `+table+` r`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		sources[table] = raw
	}
	applied, err := p.UpTo(ctx, 75)
	if err != nil || len(applied) != 1 {
		t.Fatal("real migration upgrade", err)
	}
	for table, want := range sources {
		var got string
		if err := w.pool.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]')::text FROM `+table+` r`).Scan(&got); err != nil || got != want {
			t.Fatal("upgrade changed legacy source", table, err)
		}
	}
	var projection []byte
	if err := w.pool.QueryRow(ctx, `SELECT openwatch_sudo_projection($1)`, w.f.Account.HostID()).Scan(&projection); err != nil {
		t.Fatal(err)
	}
	migrationWriterNoAuthority(t, w, true)
	// Preserve the 0075 assertions above before restoring the schema required
	// by current writers. This must run the real later migrations, not mocks.
	if _, err := p.UpTo(ctx, currentVersion); err != nil {
		t.Fatal("restore current writer schema", err)
	}
	if version, err := p.GetDBVersion(ctx); err != nil || version != currentVersion {
		t.Fatal("current writer schema was not restored", version, err)
	}
	var restored []byte
	if err := w.pool.QueryRow(ctx, `SELECT openwatch_sudo_projection($1)`, w.f.Account.HostID()).Scan(&restored); err != nil || !bytes.Equal(restored, projection) {
		t.Fatal("later migrations changed legacy sudo projection", err)
	}
	migrationWriterNoAuthority(t, w, true)
	return projection
}
func migrationWriterNoAuthority(t *testing.T, w *actualWriter, policyAbsent bool) {
	t.Helper()
	var n int
	if err := w.pool.QueryRow(writerCtx(t), `SELECT (SELECT count(*) FROM credprotect_sudo_challenges)+(SELECT count(*) FROM credprotect_sudo_evidence)+(SELECT count(*) FROM credprotect_sudo_profiles)+(SELECT count(*) FROM credprotect_sudo_submission_bindings)+(SELECT count(*) FROM credprotect_sudo_account_gates)`).Scan(&n); err != nil || n != 0 {
		t.Fatal("legacy writer inferred evidence or gate", err)
	}
	if policyAbsent {
		if err := w.pool.QueryRow(writerCtx(t), `SELECT count(*) FROM credprotect_sudo_host_policy`).Scan(&n); err != nil || n != 0 {
			t.Fatal("migration eagerly initialized policy", err)
		}
	}
}

// @spec system-credential-protection
// @ac AC-95
func TestSudoLegacyMigrationRealWriters(t *testing.T) {
	t.Run("system-credential-protection/AC-95", func(t *testing.T) {
		for _, kind := range []string{"hint", "collector", "discovery", "scheduler"} {
			for _, known := range []bool{false, true} {
				for _, change := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/known-%t/change-%t", kind, known, change), func(t *testing.T) {
						w := newActualWriter(t, kind)
						old := migrationWriterSeed(t, w, known)
						ctx := writerCtx(t)
						version := "1"
						if change {
							version = "2"
						}
						w.prepare(version)
						if !known && !change {
							w.probe.deny = true
						}
						var err error
						if kind == "hint" && !known && !change {
							err = connprofile.NewStore(w.pool).RecordSSHAuth(ctx, w.f.Account.HostID(), connprofile.AuthPassword)
						} else {
							err = w.run(ctx)
						}
						if kind == "discovery" && !known && !change {
							if err == nil || cp.RefusalReason(err) != cp.FailureExecutionNotEstablished {
								t.Fatal("unobserved migration write must retain its typed refusal", err)
							}
							var unobserved bool
							var failures int
							var status string
							if err := w.pool.QueryRow(ctx, `SELECT os_discovered_at IS NULL,(SELECT count(*) FROM host_discovery_backoff WHERE host_id=$1) FROM hosts WHERE id=$1`, w.f.Account.HostID()).Scan(&unobserved, &failures); err != nil || !unobserved || failures != 0 {
								t.Fatal("unobserved migration write became fresh or charged backoff", err)
							}
							if err := w.pool.QueryRow(ctx, `SELECT status FROM job_queue WHERE id=$1`, w.lease.JobID).Scan(&status); err != nil || status != "completed" {
								t.Fatal("unobserved migration write left an unfinished lease", status, err)
							}
						} else if err != nil {
							t.Fatal("first real migration writer", err)
						}
						epoch, _ := writerProjection(t, w.f)
						if !change || kind == "scheduler" {
							if epoch != 1 {
								t.Fatal("first no-op migration writer changed baseline")
							}
						} else if epoch <= 1 {
							t.Fatal("first changed migration writer lost OLD baseline")
						}
						writerWantEvents(t, w.f, 1, old)
						migrationWriterNoAuthority(t, w, false)
						before := writerSnapshot(t, w.f)
						if _, err := w.pool.Exec(ctx, `UPDATE credprotect_sudo_host_policy SET epoch=1,projection='{}' WHERE host_id=$1`, w.f.Account.HostID()); err == nil {
							t.Fatal("migration writer baseline reset allowed")
						}
						writerWantSnapshot(t, w.f, before)
						if kind != "hint" {
							writerRequireNoReplay(t, w)
						}
					})
				}
			}
		}
	})
}
