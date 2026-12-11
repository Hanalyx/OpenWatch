package main

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/systemconfig"
	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-109
func TestProtectedInventoryMissingProcess(t *testing.T) {
	t.Run("system-credential-protection/AC-109", func(t *testing.T) {
		pool := dbtest.FreshPool(t)
		consumers, err := buildProtectedInventory(pool, nil, systemconfig.NewStore(pool, nil), nil, nil)
		if err == nil || consumers.collector == nil || consumers.discovery == nil || consumers.liveness == nil {
			t.Fatal("composition did not retain failing consumers", err)
		}
		_, err = consumers.collector.RunCycle(context.Background(), uuid.New())
		if credprotect.RefusalReason(err) != credprotect.FailureProtectionUnavailable {
			t.Fatal("absent process did not refuse", err)
		}
		var n int
		if err = pool.QueryRow(context.Background(), `SELECT count(*) FROM credprotect_submissions`).Scan(&n); err != nil || n != 0 {
			t.Fatal("missing process admitted work", n, err)
		}
	})
}
