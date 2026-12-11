//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"testing"
)

// @spec system-credential-protection
// @ac AC-65
func TestAccountSchemaRevision(t *testing.T) {
	t.Run("system-credential-protection/AC-65", func(t *testing.T) {
		f := newFixture(t)
		for _, table := range []string{"hosts", "credentials"} {
			var n int
			err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM information_schema.columns WHERE table_schema='public' AND table_name=$1 AND column_name='auth_revision' AND is_nullable='NO' AND column_default='1'`, table).Scan(&n)
			if err != nil {
				t.Fatal(err)
			}
			if n != 1 {
				t.Errorf("%s missing database-owned auth_revision with initial value 1", table)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-81
func TestAccountSchemaHistory(t *testing.T) {
	t.Run("system-credential-protection/AC-81", func(t *testing.T) {
		f := newFixture(t)
		for _, table := range []string{"credprotect_classification_events", "credprotect_classification_heads"} {
			var exists bool
			if err := f.pool.QueryRow(context.Background(), `SELECT to_regclass($1) IS NOT NULL`, table).Scan(&exists); err != nil {
				t.Fatal(err)
			}
			if !exists {
				t.Errorf("%s missing: history cannot survive class deletion", table)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-80
func TestAccountSchemaBinding(t *testing.T) {
	t.Run("system-credential-protection/AC-80", func(t *testing.T) {
		f := newFixture(t)
		var n int
		if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM information_schema.columns WHERE table_name='credprotect_submissions' AND column_name='binding_version'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 1 {
			t.Fatal("submission has no immutable account-binding version; legacy cannot be distinguished")
		}
	})
}
