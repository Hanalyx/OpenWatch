// @spec system-schema-version-gate

package migrations

import (
	"testing"
	"testing/fstest"
)

// @ac AC-09
// The binary's version is the highest migration number, not the count of
// files: numbering with a gap still yields its highest number, and a file
// with no number fails.
func TestLatestIn_HighestNumberNotCount(t *testing.T) {
	t.Run("system-schema-version-gate/AC-09", func(t *testing.T) {
		sql := &fstest.MapFile{Data: []byte("-- +goose Up\nSELECT 1;\n")}
		got, err := latestIn(fstest.MapFS{"0001_a.sql": sql, "0003_c.sql": sql, "0002_b.sql": sql, "0007_g.sql": sql})
		if err != nil || got != 7 {
			t.Fatalf("latestIn(0001, 0002, 0003, 0007) = %d, %v; want 7", got, err)
		}
		if got, err := latestIn(fstest.MapFS{"0001_a.sql": sql, "add_users.sql": sql}); err == nil {
			t.Fatalf("latestIn with add_users.sql = %d, nil; want an error for the file with no number", got)
		}
		if got, err := latestIn(fstest.MapFS{}); err == nil {
			t.Fatalf("latestIn of no files = %d, nil; want an error", got)
		}
	})
}
