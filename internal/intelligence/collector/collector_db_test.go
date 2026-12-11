// @spec system-os-intelligence
//
// AC traceability (this file):
//
//	AC-11  TestRunCycle_PublishesIntelligenceEventsOnBus
//	AC-12  TestRunCycle_EmitsAuditPerTaxonomyCode

package collector

import (
	"context"
	"testing"

	"github.com/Hanalyx/openwatch/internal/audit"
	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/Hanalyx/openwatch/internal/eventbus"
	"github.com/Hanalyx/openwatch/internal/identity"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func freshDBCollector(t *testing.T) (*pgxpool.Pool, uuid.UUID, *credential.Service) {
	t.Helper()
	pool := dbtest.FreshPool(t)
	ctx := context.Background()
	if err := secretkey.SetEphemeral(); err != nil {
		t.Fatalf("SetEphemeral: %v", err)
	}
	// FreshPool drops its owned clone instead of truncating retained state.

	createdBy, _ := uuid.NewV7()
	hash, _ := identity.HashPassword("seed-pw-12345-aa")
	_, err := pool.Exec(ctx,
		`INSERT INTO users (id, username, email, password_hash) VALUES ($1, $2, $3, $4)`,
		createdBy, "intel-creator", "intel@example.com", hash)
	if err != nil {
		t.Fatalf("seed user: %v", err)
	}
	hostID, _ := uuid.NewV7()
	_, err = pool.Exec(ctx,
		`INSERT INTO hosts (id, hostname, ip_address, created_by)
		 VALUES ($1, $2, $3::inet, $4)`,
		hostID, "intel-host-"+hostID.String()[:8], "192.0.2.20", createdBy)
	if err != nil {
		t.Fatalf("seed host: %v", err)
	}
	credSvc := credential.NewService(pool)
	_, err = credSvc.NewCredential(ctx, credential.NewParams{
		Scope:      credential.ScopeSystem,
		Name:       "default-intel",
		Username:   "admin",
		AuthMethod: credential.AuthPassword,
		Password:   "test-password",
		IsDefault:  true,
		CreatedBy:  createdBy,
	})
	if err != nil {
		t.Fatalf("seed system default credential: %v", err)
	}
	return pool, hostID, credSvc
}

// @ac AC-11
func TestRunCycle_PublishesIntelligenceEventsOnBus(t *testing.T) {
	t.Run("system-os-intelligence/AC-11", func(t *testing.T) {
		bus := newStubBus()
		f, svc, commands := collectorFixture(t, audit.Emit, bus)
		if _, err := svc.RunCycle(context.Background(), f.Host); err != nil {
			t.Fatal(err)
		}
		commands.version = "2"
		events, err := svc.RunCycle(context.Background(), f.Host)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) == 0 || !bus.Saw(eventbus.EventKindIntelligenceEvent) {
			t.Fatal("observed package change did not publish")
		}
	})
}

// @ac AC-12
func TestRunCycle_EmitsAuditPerTaxonomyCode(t *testing.T) {
	t.Run("system-os-intelligence/AC-12", func(t *testing.T) {
		recorder := newAuditRecorder()
		f, svc, commands := collectorFixture(t, recorder.Emit, nil)
		if _, err := svc.RunCycle(context.Background(), f.Host); err != nil {
			t.Fatal(err)
		}
		commands.version = "2"
		events, err := svc.RunCycle(context.Background(), f.Host)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) == 0 {
			t.Fatal("test did not generate an attributed change")
		}
		for _, event := range events {
			if recorder.CountFor(audit.Code(event.Code)) != 1 {
				t.Fatal("audit count for accepted event", event.Code)
			}
		}
	})
}
