//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-80
func TestAccountUpgradeCompatibility(t *testing.T) {
	t.Run("system-credential-protection/AC-80", func(t *testing.T) {
		f, _, p := accountFixture(t)
		ctx := context.Background()
		bindClass(t, f, p.Account(), Target{Scope: ScopeLocal})
		held := boundReserve(t, f, p, KindVerification)
		source, err := os.ReadFile("../db/migrations/0074_credential_account_binding.sql")
		if err != nil {
			t.Fatal(err)
		}
		up, down, ok := strings.Cut(string(source), "-- +goose Down")
		if !ok {
			t.Fatal("no rollback boundary")
		}
		tx, err := f.pool.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		restoreMutation := fixtureEmptyMutationMigration(t, ctx, tx)
		if _, err := tx.Exec(ctx, down); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, up); err != nil {
			t.Fatal(err)
		}
		restoreMutation()
		var legacy bool
		var tracking string
		if err := tx.QueryRow(ctx, `SELECT binding_version IS NULL,fence_tracking FROM credprotect_submissions WHERE id=$1`, held.ID).Scan(&legacy, &tracking); err != nil || !legacy || tracking != "unpassed" {
			t.Fatalf("binding inferred or tracking rewritten: %v", err)
		}
		var classLegacy bool
		if err := tx.QueryRow(ctx, `SELECT classified_username IS NULL AND classification_event_id IS NULL FROM credprotect_credential_classes WHERE credential_id=$1`, p.Account().credential).Scan(&classLegacy); err != nil || !classLegacy {
			t.Fatal("classification inferred")
		}
		store := New(tx, WithClock(f.clock), WithProcesses(f.procs))
		if err := store.Fence(ctx, held.ID, FenceSSHPassword, p); !errors.Is(err, ErrAccountBindingMissing) {
			t.Fatalf("legacy transmission: %v", err)
		}
		result, err := store.Settle(ctx, held.ID, OutcomeUnknown)
		if err != nil || !result.Released || len(result.Blocks) == 0 {
			t.Fatalf("legacy outcome suppressed: %+v %v", result, err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-80
func TestAccountBindingImmutabilityAndMissingRows(t *testing.T) {
	t.Run("system-credential-protection/AC-80", func(t *testing.T) {
		f, h, p := accountFixture(t)
		ctx := context.Background()
		held := boundReserve(t, f, p, KindVerification)
		for _, set := range []string{"binding_version=NULL", "bound_login='replacement'", "bound_host_revision=bound_host_revision+1", "bound_credential_revision=bound_credential_revision+1", "username='other'", "class='confirmed_local'", "alias_ids=ARRAY[decode(repeat('00',32),'hex')]", "bound_root_id=gen_random_uuid()"} {
			if _, err := f.pool.Exec(ctx, "UPDATE credprotect_submissions SET "+set+" WHERE id=$1", held.ID); err == nil {
				t.Errorf("recorded binding changed: %s", set)
			}
		}
		if _, err := f.pool.Exec(ctx, `DELETE FROM credentials WHERE id=$1`, p.Account().credential); err != nil {
			t.Fatal(err)
		}
		if err := f.store.Store.Fence(ctx, held.ID, FenceSSHPassword, p); !errors.Is(err, ErrAccountSnapshotChanged) {
			t.Fatalf("FK-null transmission: %v", err)
		}
		if _, err := fixtureMaintenanceExec(ctx, f.pool, `DELETE FROM hosts WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		f.clock.Advance(2 * time.Minute)
		if result, err := f.store.ReleaseIfUntransmittable(ctx, held.ID); err != nil || !result.Released {
			t.Fatalf("missing rows suppressed safe release: %+v %v", result, err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-80
func TestAccountRestoreSupportBoundary(t *testing.T) {
	t.Run("system-credential-protection/AC-80", func(t *testing.T) {
		source, err := os.ReadFile("../../docs/runbooks/UPGRADE_PROCEDURE.md")
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Join(strings.Fields(string(source)), " ")
		for _, clause := range []string{"cannot detect identical row replacement with the same UUID and revision", "UUID reuse while any OpenWatch process remains alive is unsupported", "discard all prepared values, connections and in-memory settlement queues", "Do not carry process memory or prepared values across a restore", "Evidence absent from the backup does not return"} {
			if !strings.Contains(text, clause) {
				t.Errorf("missing restore support rule: %s", clause)
			}
		}
	})
}
