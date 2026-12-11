//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/Hanalyx/openwatch/internal/retention"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
)

func legacyMigrationProvider(t *testing.T, pool *pgxpool.Pool) *goose.Provider {
	t.Helper()
	db := stdlib.OpenDBFromPool(pool)
	t.Cleanup(func() { _ = db.Close() })
	p, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS())
	if err != nil {
		t.Fatal(err)
	}
	return p
}
func legacyMove(t *testing.T, p *goose.Provider, version int64) {
	t.Helper()
	ctx := boundedCtx(t)
	v, err := p.GetDBVersion(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if v > version {
		_, err = p.DownTo(ctx, version)
	} else {
		_, err = p.UpTo(ctx, version)
	}
	if err != nil {
		t.Fatalf("migration to %d: %v", version, err)
	}
	if v, err = p.GetDBVersion(ctx); err != nil || v != version {
		t.Fatal("wrong migration version", v, err)
	}
}
func legacySeedSources(t *testing.T, sf *sudoFixture, known bool) {
	t.Helper()
	ctx := boundedCtx(t)
	for _, q := range []string{
		`UPDATE hosts SET os_family='rhel',os_version='1',architecture='x86_64',platform_identifier='platform:el9' WHERE id=$1`,
		`INSERT INTO host_system_info(host_id,os_name,os_version,os_version_full,os_id,os_pretty_name,platform_identifier,os_family,architecture,apparmor_enabled,category_freshness) VALUES($1,'RHEL','1','1','rhel','RHEL','platform:el9','rhel','x86_64',false,'{"os_release":{"status":"ok"},"apparmor":{"status":"ok"}}')`,
		`INSERT INTO host_intelligence_state(host_id,snapshot,collected_at,category_freshness) VALUES($1,'{"packages":{"sudo":"1"}}',clock_timestamp(),'{"packages":{"status":"ok"}}')`,
		`INSERT INTO host_connection_profile(host_id,sudo_mode) VALUES($1,'password')`,
	} {
		if _, err := sf.f.pool.Exec(ctx, q, sf.host); err != nil {
			t.Fatal("pre-migration source seed", err)
		}
	}
	if !known {
		for _, q := range []string{
			`UPDATE hosts SET os_family=NULL,os_version=NULL,architecture=NULL,platform_identifier=NULL WHERE id=$1`,
			`UPDATE host_system_info SET category_freshness='{}' WHERE host_id=$1`,
			`UPDATE host_intelligence_state SET category_freshness='{}' WHERE host_id=$1`,
			`UPDATE host_connection_profile SET sudo_mode=NULL WHERE host_id=$1`,
		} {
			if _, err := sf.f.pool.Exec(ctx, q, sf.host); err != nil {
				t.Fatal(err)
			}
		}
	}
}
func legacyWantEmptySudo(t *testing.T, sf *sudoFixture) {
	t.Helper()
	for _, table := range sudoSchemaTables {
		if sudoCount(t, sf.f, table) != 0 {
			t.Fatal("legacy migration inferred sudo authority", table)
		}
	}
}
func legacySourceSnapshot(t *testing.T, pool *pgxpool.Pool) map[string][32]byte {
	t.Helper()
	out := map[string][32]byte{}
	for _, table := range []string{"hosts", "host_system_info", "host_intelligence_state", "host_connection_profile", "credentials", "credprotect_submissions"} {
		var raw []byte
		if err := pool.QueryRow(boundedCtx(t), `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]')::text FROM `+pgx.Identifier{table}.Sanitize()+` r`).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		out[table] = sha256.Sum256(raw)
	}
	return out
}
func legacyWantSources(t *testing.T, pool *pgxpool.Pool, before map[string][32]byte) {
	t.Helper()
	after := legacySourceSnapshot(t, pool)
	for table, h := range before {
		if after[table] != h {
			t.Error("migration changed legacy source", table)
		}
	}
}
func legacyUpgrade(t *testing.T, sf *sudoFixture, p *goose.Provider, before map[string][32]byte) {
	t.Helper()
	legacyMove(t, p, 75)
	legacyWantSources(t, sf.f.pool, before)
	legacyWantEmptySudo(t, sf)
	ctx := boundedCtx(t)
	rows, err := p.UpTo(ctx, 75)
	if err != nil || len(rows) != 0 {
		t.Fatal("upgrade retry not a no-op", err)
	}
	legacyWantSources(t, sf.f.pool, before)
}

// @spec system-credential-protection
// @ac AC-95
func TestSudoLegacyMigrationBegin(t *testing.T) {
	t.Run("system-credential-protection/AC-95", func(t *testing.T) {
		for _, known := range []bool{false, true} {
			t.Run(fmt.Sprintf("known-%t", known), func(t *testing.T) {
				sf := newSudoFixture(t)
				p := legacyMigrationProvider(t, sf.f.pool)
				legacyMove(t, p, 74)
				legacySeedSources(t, sf, known)
				before := legacySourceSnapshot(t, sf.f.pool)
				legacyUpgrade(t, sf, p, before)
				ctx := boundedCtx(t)
				var actual []byte
				if err := sf.f.pool.QueryRow(ctx, `SELECT openwatch_sudo_projection($1)`, sf.host).Scan(&actual); err != nil {
					t.Fatal(err)
				}
				c := sf.begin(t)
				var projection []byte
				var epoch int64
				if err := sf.f.pool.QueryRow(ctx, `SELECT epoch,projection FROM credprotect_sudo_host_policy WHERE host_id=$1`, sf.host).Scan(&epoch, &projection); err != nil || epoch != 1 || string(actual) != string(projection) {
					t.Fatal("Begin lost canonical migration baseline", err)
				}
				if c.context.PolicyEpoch != 1 || c.context.AccountEpoch != 1 || sudoCount(t, sf.f, "credprotect_sudo_evidence") != 0 || sudoCount(t, sf.f, "credprotect_sudo_profiles") != 0 || sudoCount(t, sf.f, "credprotect_sudo_submission_bindings") != 0 {
					t.Fatal("Begin inferred evidence from observations")
				}
				var valid bool
				if err := sf.f.pool.QueryRow(ctx, `SELECT COALESCE(projection->'hosts'->>'os_version'='1',false)=$2 AND (projection->'host_system_info'->'os_release' IS DISTINCT FROM 'null'::jsonb)=$2 AND (projection->'host_intelligence_state'->'packages' IS DISTINCT FROM 'null'::jsonb)=$2 FROM credprotect_sudo_host_policy WHERE host_id=$1`, sf.host, known).Scan(&valid); err != nil || !valid {
					t.Fatal("known/unknown baseline mismatch", err)
				}
				if err := connprofile.NewStore(sf.f.pool).RecordSSHAuth(ctx, sf.host, connprofile.AuthPassword); err != nil {
					t.Fatal(err)
				}
				if sudoEpoch(t, sf) != 1 {
					t.Fatal("SSH-only first write changed policy")
				}
				if err := connprofile.NewStore(sf.f.pool).RecordSudoMode(ctx, sf.host, connprofile.SudoNopasswd); err != nil {
					t.Fatal(err)
				}
				if sudoEpoch(t, sf) != 2 || sudoCount(t, sf.f, "credprotect_sudo_policy_events") != 1 {
					t.Fatal("first change lost initialized OLD")
				}
				state := sudoAcceptanceSnapshot(t, sf.f)
				if _, err := sf.f.pool.Exec(ctx, `UPDATE credprotect_sudo_host_policy SET epoch=1,projection='{}' WHERE host_id=$1`, sf.host); err == nil {
					t.Fatal("retained baseline reset accepted")
				}
				wantSudoAcceptanceSnapshot(t, sf.f, state)
			})
		}
	})
}

// This row starts at schema 74, before durable sudo state. It represents a
// historical shape, not execution of an old binary. All database guards run.
func legacySubmission(t *testing.T, sf *sudoFixture, shape, path string) Submission {
	t.Helper()
	ctx := boundedCtx(t)
	sub := boundReserve(t, sf.f, sf.auth, KindVerification)
	row := sudoSchemaRow(t, sf, "credprotect_submissions", "id", sub.ID)
	if _, err := sf.f.pool.Exec(ctx, `DELETE FROM credprotect_submissions WHERE id=$1`, sub.ID); err != nil {
		t.Fatal(err)
	}
	row["stage"] = "sudo"
	if shape == "older-account" {
		for key := range row {
			if strings.HasPrefix(key, "bound_") || key == "binding_version" {
				row[key] = nil
			}
		}
	}
	if path == "untracked" {
		row["fence_tracking"] = "untracked"
	}
	if path == "owner-unknown" {
		row["owner_registration_id"] = nil
	}
	tx, err := sf.f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	sudoSchemaSetupInsert(t, tx, "credprotect_submissions", row)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if path == "native-passed" {
		if _, err := sf.f.pool.Exec(ctx, `UPDATE credprotect_submissions SET fence_tracking='passed',fence_stage='sudo_launch',fence_passed_at=$2 WHERE id=$1`, sub.ID, sf.f.clock.Now()); err != nil {
			t.Fatal(err)
		}
	}
	return sub
}

// @spec system-credential-protection
// @ac AC-95
func TestSudoLegacyMigrationOutcomesAndProof(t *testing.T) {
	t.Run("system-credential-protection/AC-95", func(t *testing.T) {
		paths := []string{"verified", "rejected", "unsuccessful", "unknown", "ambiguous", "unsupported_profile", "not_submitted", "local_decrypt_failed", "expiry", "untransmittable", "native-unpassed", "native-passed", "untracked", "owner-unknown"}
		for _, shape := range []string{"account-bound", "older-account"} {
			for _, path := range paths {
				t.Run(shape+"/"+path, func(t *testing.T) {
					sf := newSudoFixture(t)
					p := legacyMigrationProvider(t, sf.f.pool)
					legacyMove(t, p, 74)
					legacySeedSources(t, sf, true)
					sub := legacySubmission(t, sf, shape, path)
					before := legacySourceSnapshot(t, sf.f.pool)
					legacyUpgrade(t, sf, p, before)
					ctx := boundedCtx(t)
					state := sudoAcceptanceSnapshot(t, sf.f)
					for _, stage := range []FenceStage{FenceSudoLaunch, FenceSudoPrompt, FenceSSHPassword, FenceSSHPublicKey, FenceSSHKeyboardInteractive} {
						if err := sf.f.StoreBase().Fence(ctx, sub.ID, stage, sf.auth); err == nil {
							t.Fatal("old sudo attempt transmitted", stage)
						}
						wantSudoAcceptanceSnapshot(t, sf.f, state)
					}
					var res Result
					var err error
					switch path {
					case "expiry", "untransmittable", "untracked", "owner-unknown", "native-unpassed", "native-passed":
						sf.f.clock.Advance(2 * time.Minute)
						switch path {
						case "expiry":
							var n int
							n, err = sf.f.StoreBase().Expire(ctx)
							if n != 1 {
								t.Fatal("legacy expiry lost", n)
							}
						case "untransmittable", "untracked":
							res, err = sf.f.StoreBase().ReleaseIfUntransmittable(ctx, sub.ID)
						default:
							sf.f.procs.kill(owner.PID)
							res, err = sf.f.StoreBase().ReleaseIfTerminated(ctx, sub.ID)
						}
						if path == "untracked" || path == "owner-unknown" {
							want := ErrNotUntransmittable
							if path == "owner-unknown" {
								want = ErrNotTerminated
							}
							if !errors.Is(err, want) {
								t.Fatal("legacy uncertainty became proof", err)
							}
							wantSudoAcceptanceSnapshot(t, sf.f, state)
							if _, err = sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeNotSubmitted); err != nil {
								t.Fatal("legacy refusal blocked owner outcome", err)
							}
						} else {
							if err != nil {
								t.Fatal("legacy supported proof refused", err)
							}
							if path != "expiry" && !res.Released {
								t.Fatal("legacy proof did not release")
							}
							var by string
							var held bool
							if err := sf.f.pool.QueryRow(ctx, `SELECT outcome_by,slot_held FROM credprotect_submissions WHERE id=$1 AND outcome='unknown'`, sub.ID).Scan(&by, &held); err != nil {
								t.Fatal("legacy unknown missing", err)
							}
							if (path == "expiry") != held {
								t.Fatal("legacy proof slot state wrong")
							}
							wantBy := "expiry"
							if strings.HasPrefix(path, "native-") {
								wantBy = "termination"
							}
							if by != wantBy {
								t.Fatal("legacy proof outcome source changed")
							}
							if path == "untransmittable" && sf.f.count(`SELECT count(*) FROM credprotect_untransmittable_proofs WHERE submission_id=$1`, sub.ID) != 1 {
								t.Fatal("legacy untransmittable proof missing")
							}
							if strings.HasPrefix(path, "native-") && sf.f.count(`SELECT count(*) FROM credprotect_termination_proofs WHERE submission_id=$1 AND owner_registration_id=$2`, sub.ID, owner.Registration) != 1 {
								t.Fatal("legacy native proof lost registration")
							}
							proofState := sudoAcceptanceSnapshot(t, sf.f)
							switch path {
							case "expiry":
								n, e := sf.f.StoreBase().Expire(ctx)
								if e != nil || n != 0 {
									t.Fatal("legacy expiry repeated", e)
								}
							case "untransmittable":
								r, e := sf.f.StoreBase().ReleaseIfUntransmittable(ctx, sub.ID)
								if e != nil || r.Released {
									t.Fatal("legacy proof repeated", e)
								}
							default:
								r, e := sf.f.StoreBase().ReleaseIfTerminated(ctx, sub.ID)
								if e != nil || r.Released {
									t.Fatal("legacy native proof repeated", e)
								}
							}
							wantSudoAcceptanceSnapshot(t, sf.f, proofState)
							if path == "expiry" || path == "untransmittable" {
								r, e := sf.f.StoreBase().Settle(ctx, sub.ID, OutcomeUnsupportedProfile)
								if e != nil || !r.Late {
									t.Fatal("legacy late violation refused", e)
								}
							}
						}
					default:
						outcome := Outcome(path)
						res, err = sf.f.StoreBase().Settle(ctx, sub.ID, outcome)
						if err != nil || !res.Released {
							t.Fatal("legacy outcome refused", path, err)
						}
						if outcome.restrictive() && sf.f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id=$1 AND identity_id=$2 AND kind='block'`, sub.ID, sub.Identity) != 1 {
							t.Fatal("legacy restrictive outcome lost target")
						}
						if outcome == OutcomeVerified && res.Recovery == uuid.Nil {
							t.Fatal("legacy success lost recovery")
						}
						duplicate := sudoAcceptanceSnapshot(t, sf.f)
						if r, e := sf.f.StoreBase().Settle(ctx, sub.ID, outcome); e != nil || !r.Duplicate {
							t.Fatal("legacy duplicate refused", e)
						}
						wantSudoAcceptanceSnapshot(t, sf.f, duplicate)
					}
					legacyWantEmptySudo(t, sf)
					saved := sudoAcceptanceSnapshot(t, sf.f)
					if err := retention.NewSweeper(sf.f.pool, nil).WithBatchSize(1).Sweep(ctx); err != nil {
						t.Fatal("legacy retention failed", err)
					}
					wantSudoAcceptanceSnapshot(t, sf.f, saved)
				})
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-95
func TestSudoLegacyRunbookLimits(t *testing.T) {
	t.Run("system-credential-protection/AC-95", func(t *testing.T) {
		raw, err := os.ReadFile("../../docs/runbooks/UPGRADE_PROCEDURE.md")
		if err != nil {
			t.Fatal(err)
		}
		_, s, ok := strings.Cut(string(raw), "### Durable sudo profile migration")
		if !ok {
			t.Fatal("migration runbook section missing")
		}
		s, _, _ = strings.Cut(s, "### Native owner recovery limits")
		for _, text := range []string{"Stop every OpenWatch process", "Mixed versions are unsupported", "Rolling back 0075 drops these records", "A restore cannot recover", "process-memory discard", "UUID-reuse limits", "Production issuance stays disabled", "Consumer wiring and rollout evidence remain"} {
			if !strings.Contains(s, text) {
				t.Error("upgrade/downgrade rule missing", text)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-95
func TestSudoLegacyFreshCumulativeMigration(t *testing.T) {
	t.Run("system-credential-protection/AC-95", func(t *testing.T) {
		for _, known := range []bool{false, true} {
			t.Run(fmt.Sprintf("known-%t", known), func(t *testing.T) {
				original := newSudoFixture(t)
				ctx := boundedCtx(t)
				admin := original.f.pool
				name := "p603b_ac95_" + strings.ReplaceAll(uuid.NewString(), "-", "") + "_test"
				if _, err := admin.Exec(ctx, `CREATE DATABASE `+pgx.Identifier{name}.Sanitize()); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() {
					if _, err := admin.Exec(context.Background(), `DROP DATABASE `+pgx.Identifier{name}.Sanitize()+` WITH (FORCE)`); err != nil {
						t.Error("drop owned cumulative database", err)
					}
				})
				config := admin.Config().Copy()
				config.ConnConfig.Database = name
				pool, err := pgxpool.NewWithConfig(ctx, config)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(pool.Close)
				provider := legacyMigrationProvider(t, pool)
				legacyMove(t, provider, 74)
				// Reuse fixture clocks and encryption only. All rows are created in the
				// newly migrated database through the normal account helpers.
				f := fixture{t: t, pool: pool, clock: original.f.clock, procs: original.f.procs,
					user: original.f.user, dekPath: original.f.dekPath,
					prepared: make(map[string]PreparedAuthentication), subAuth: make(map[uuid.UUID]PreparedAuthentication)}
				f.store = fixtureView(New(pool, WithClock(f.clock), WithProcesses(f.procs)), &f)
				fixtureKeyring = newTestKeyring(t, pool)
				if _, err := pool.Exec(ctx, `INSERT INTO users(id,username,email,password_hash) VALUES($1,'cumulative','cumulative@example.com','fixture-unused-hash')`, f.user); err != nil {
					t.Fatal(err)
				}
				owner, err = f.StoreBase().RegisterOwner(ctx)
				if err != nil {
					t.Fatal(err)
				}
				h := f.host()
				auth := accountAuth(t, &f, h, "cumulative-owner", "cumulative-fixture-password")
				sf := sudoFixtureFor(t, &f, h, auth)
				legacySeedSources(t, sf, known)
				legacy := legacySubmission(t, sf, "account-bound", "untransmittable")
				before := legacySourceSnapshot(t, pool)
				legacyUpgrade(t, sf, provider, before)
				c := sf.begin(t)
				if c.context.PolicyEpoch != 1 || c.context.AccountEpoch != 1 {
					t.Fatal("fresh cumulative baseline not epoch one")
				}
				ref, err := sf.issuer.Commit(ctx, c, sf.artifact(c))
				if err != nil || ref.id == uuid.Nil {
					t.Fatal("fresh cumulative authenticated control", err)
				}
				if f.count(`SELECT count(*) FROM credprotect_sudo_submission_bindings WHERE submission_id=$1`, legacy.ID) != 0 {
					t.Fatal("legacy row gained binding")
				}
				// Isolated schema rollback demonstrates evidence loss. It is not an
				// approved downgrade procedure or a production restore test.
				legacyMove(t, provider, 74)
				legacyMove(t, provider, 75)
				legacyWantSources(t, pool, before)
				legacyWantEmptySudo(t, sf)
				if r, e := sf.issuer.Commit(ctx, c, sf.artifact(c)); e == nil || r != (SudoProfileReference{}) {
					t.Fatal("lost challenge revived after reapply")
				}
				legacyWantEmptySudo(t, sf)
			})
		}
	})
}
