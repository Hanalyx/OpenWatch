// @spec system-remediation-evidence
//
// Upgrade order between OW-97's migration 0069 and the credential-protection
// migrations, which were written as 0069 to 0077 on an unpublished branch and
// land on main as 0070 to 0078 (spec C-05).

package remediation

import (
	"context"
	"database/sql"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/pressly/goose/v3"

	"github.com/Hanalyx/openwatch/internal/db/migrations"
)

// p6Migrations maps each credential-protection migration's file on main to
// the name it had on the unpublished branch (31f08c9d).
var p6Migrations = []struct {
	version     int64
	main, chain string
}{
	{70, "0070_credential_protection_recovery.sql", "0069_credential_protection_recovery.sql"},
	{71, "0071_credential_protection_fence_tracking.sql", "0070_credential_protection_fence_tracking.sql"},
	{72, "0072_credential_protection_untransmittable.sql", "0071_credential_protection_untransmittable.sql"},
	{73, "0073_credential_protection_native_proof.sql", "0072_credential_protection_native_proof.sql"},
	{74, "0074_credential_account_binding.sql", "0073_credential_account_binding.sql"},
	{75, "0075_sudo_profiles.sql", "0074_sudo_profiles.sql"},
	{76, "0076_observation_origins.sql", "0075_observation_origins.sql"},
	{77, "0077_scan_terminal_publication.sql", "0076_scan_terminal_publication.sql"},
	{78, "0078_mutation_ownership.sql", "0077_mutation_ownership.sql"},
}

// @ac AC-22
// A database at 0069 holding signed v2 envelope bytes upgrades through 0070
// to 0078: each P6 version applies once, the column and its comment are
// unchanged, and the reader returns the same bytes, which verify.
func TestEvidence_UpgradeFrom0069ThroughP6Migrations(t *testing.T) {
	t.Run("system-remediation-evidence/AC-22", func(t *testing.T) {
		ctx := context.Background()
		names, err := migrations.List()
		if err != nil {
			t.Fatalf("list migrations: %v", err)
		}
		for _, m := range p6Migrations {
			if !containsName(names, m.main) {
				t.Fatalf("migration %s is not embedded", m.main)
			}
		}
		if !containsName(names, "0069_remediation_evidence_envelope_raw.sql") {
			t.Fatal("migration 0069_remediation_evidence_envelope_raw.sql is not embedded")
		}

		pool, sqlDB := freshDBAt(t, 69)
		svc := NewService(pool, fakeEmitter(&[]emitCall{}))
		v := vectors(t)["v2/number-exponent"]
		if got := numberToken(v.Envelope); got != "1e20" {
			t.Fatalf("fixture spells the number %q, want 1e20", got)
		}
		reqID := executingRequestAtSchema(t, pool, "ev-ac22")
		// The journal INSERT as RecordExecution issued it at migration 0069.
		if _, err := pool.Exec(ctx, `
			INSERT INTO remediation_transactions
				(id, request_id, ordinal, rule_id, kensa_txn_id,
				 mechanism, phase_result, evidence, steps, pre_state,
				 kensa_version, dry_run, applied_at, evidence_envelope_raw)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10::jsonb,$11,false,now(),$12::bytea)`,
			uuid.Must(uuid.NewV7()), reqID, 0, "ev-ac22", fixtureTxnID.String(), nil,
			"committed", v.Envelope, []byte("[]"), []byte("[]"), "v0.12.0", v.Envelope); err != nil {
			t.Fatalf("0069-era insert: %v", err)
		}

		if err := goose.UpToContext(ctx, sqlDB, ".", 78); err != nil {
			t.Fatalf("migrate 69 to 78: %v", err)
		}
		var current int64
		if err := pool.QueryRow(ctx, `SELECT max(version_id) FROM goose_db_version WHERE is_applied`).Scan(&current); err != nil {
			t.Fatalf("read goose version: %v", err)
		}
		if current != 78 {
			t.Errorf("goose version after upgrade = %d, want 78", current)
		}
		for _, m := range p6Migrations {
			var n int
			if err := pool.QueryRow(ctx,
				`SELECT count(*) FROM goose_db_version WHERE version_id = $1 AND is_applied`, m.version).Scan(&n); err != nil {
				t.Fatalf("read version %d: %v", m.version, err)
			}
			if n != 1 {
				t.Errorf("version %d (%s) recorded applied %d times, want 1", m.version, m.main, n)
			}
		}
		var dataType string
		var comment sql.NullString
		if err := pool.QueryRow(ctx, `
			SELECT c.data_type, col_description('remediation_transactions'::regclass, a.attnum)
			  FROM information_schema.columns c
			  JOIN pg_attribute a ON a.attrelid = 'remediation_transactions'::regclass AND a.attname = c.column_name
			 WHERE c.table_name = 'remediation_transactions' AND c.column_name = 'evidence_envelope_raw'`).
			Scan(&dataType, &comment); err != nil {
			t.Fatalf("evidence_envelope_raw after migrating to 78: %v", err)
		}
		if dataType != "bytea" || comment.String != evidenceRawColumnComment {
			t.Errorf("column after upgrade is %s with a %d-byte comment, want bytea with the 0069 comment", dataType, len(comment.String))
		}
		raw, has := rawColumn(t, pool, reqID)
		if !has {
			t.Fatal("evidence_envelope_raw lost its bytes across 0070 to 0078")
		}
		wantSameBytes(t, "stored envelope bytes", raw, v.Envelope)
		got := readOne(t, svc, reqID)
		if got.Form != EvidenceSignedOriginal {
			t.Errorf("form %q, want %q", got.Form, EvidenceSignedOriginal)
		}
		wantSameBytes(t, "reader bytes", got.Bytes, v.Envelope)
		wantVerifies(t, "reader bytes", got.Bytes, v, "v2")
	})
}

// chainNumberedFS is the migration set a database would have been built from
// on the unpublished branch: main's 0001 to 0068 and the P6 files under their
// old names, without OW-97's 0069.
func chainNumberedFS(t *testing.T) fs.FS {
	t.Helper()
	src := migrations.FS()
	names, err := migrations.List()
	if err != nil {
		t.Fatalf("list migrations: %v", err)
	}
	out := fstest.MapFS{}
	rename := map[string]string{}
	for _, m := range p6Migrations {
		rename[m.main] = m.chain
	}
	for _, name := range names {
		if name == "0069_remediation_evidence_envelope_raw.sql" {
			continue
		}
		raw, err := fs.ReadFile(src, name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if old, ok := rename[name]; ok {
			name = old
		}
		out[name] = &fstest.MapFile{Data: raw, Mode: 0o444}
	}
	return out
}

// A database migrated with the branch's numbering records versions 69 to 77
// for the P6 files. The released migrator compares version numbers only, so
// it treats OW-97's 0069 as applied and retries the P6 mutation migration as
// 0078. This measures that the result is a reported failure, not a schema at
// 78 without the evidence column.
func TestEvidence_ChainNumberedDatabaseIsNotSilentlyUpgraded(t *testing.T) {
	ctx := context.Background()
	// 0001 is identical in both layouts; the provider continues from it.
	pool, sqlDB := freshDBAt(t, 1)
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, chainNumberedFS(t))
	if err != nil {
		t.Fatalf("chain-numbered provider: %v", err)
	}
	if _, err := provider.UpTo(ctx, 77); err != nil {
		t.Fatalf("migrate with the branch numbering to 77: %v", err)
	}

	applyErr := migrations.Apply(ctx, pool)
	t.Logf("migrations.Apply on a chain-numbered database: %v", applyErr)
	var current int64
	if err := pool.QueryRow(ctx, `SELECT max(version_id) FROM goose_db_version WHERE is_applied`).Scan(&current); err != nil {
		t.Fatalf("read goose version: %v", err)
	}
	hasColumn := columnExists(t, pool, "remediation_transactions", "evidence_envelope_raw")
	t.Logf("after Apply: goose version %d, evidence_envelope_raw present %v", current, hasColumn)
	if applyErr == nil && !hasColumn {
		t.Fatalf("Apply succeeded and left the schema at %d without evidence_envelope_raw", current)
	}
	if applyErr == nil {
		t.Fatalf("Apply succeeded on a chain-numbered database (version %d); expected a reported failure", current)
	}
	if current != 77 {
		t.Errorf("goose version after the failed Apply = %d, want 77 (nothing recorded)", current)
	}
	if hasColumn {
		t.Error("evidence_envelope_raw appeared although 0069 was skipped")
	}
}

// executingRequestAtSchema writes an executing request with the columns that
// exist from migration 0037 on. The service's own queries read columns that
// 0078 adds, so it cannot seed a database held at an earlier version.
func executingRequestAtSchema(t *testing.T, pool *pgxpool.Pool, ruleID string) uuid.UUID {
	t.Helper()
	suffix := strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	requester := seedUser(t, pool, "ev-requester-"+suffix)
	reviewer := seedUser(t, pool, "ev-reviewer-"+suffix)
	hostID := seedHost(t, pool, requester)
	id := uuid.Must(uuid.NewV7())
	if _, err := pool.Exec(context.Background(), `
		INSERT INTO remediation_requests
			(id, host_id, rule_id, status, requested_by, reviewed_by, reviewed_at, review_note)
		VALUES ($1, $2, $3, 'executing', $4, $5, now(), 'ok')`,
		id, hostID, ruleID, requester, reviewer); err != nil {
		t.Fatalf("seed executing request: %v", err)
	}
	return id
}

func containsName(names []string, want string) bool {
	for _, n := range names {
		if n == want {
			return true
		}
	}
	return false
}

func columnExists(t *testing.T, pool *pgxpool.Pool, table, column string) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(context.Background(), `
		SELECT EXISTS (SELECT 1 FROM information_schema.columns
		 WHERE table_name = $1 AND column_name = $2)`, table, column).Scan(&ok); err != nil {
		t.Fatalf("column lookup: %v", err)
	}
	return ok
}
