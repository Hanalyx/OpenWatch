//go:build openwatch_adapter_fixture

package credprotect

import (
	"crypto/sha256"
	"testing"

	"github.com/jackc/pgx/v5"
)

// sudoAcceptanceSnapshot includes every protection table and live policy source.
// Hash rows in memory so assertion failures cannot disclose stored secrets.
func sudoAcceptanceSnapshot(t *testing.T, f *fixture) map[string][32]byte {
	t.Helper()
	ctx := boundedCtx(t)
	rows, err := f.pool.Query(ctx, `SELECT tablename FROM pg_tables WHERE schemaname='public'
		AND (tablename LIKE 'credprotect_%' OR tablename IN
		('hosts','credentials','host_system_info','host_intelligence_state','host_connection_profile')) ORDER BY tablename`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	out := make(map[string][32]byte, len(tables))
	for _, name := range tables {
		var data []byte
		if err := f.pool.QueryRow(ctx, `SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY to_jsonb(r)::text),'[]')::text
			FROM `+pgx.Identifier{name}.Sanitize()+` r`).Scan(&data); err != nil {
			t.Fatal(err)
		}
		out[name] = sha256.Sum256(data)
	}
	return out
}
