package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// seedAPIObservations attributes positive serialization fixtures through the real
// capture/merge/write boundary. Unattributed legacy fixtures remain untouched.
// This helper performs no authentication and grants no credential evidence.
func seedAPIObservations(t *testing.T, pool *pgxpool.Pool, id uuid.UUID, consumer string, ok bool, fields ...string) {
	t.Helper()
	updates := map[string]credprotect.FieldObservation{}
	for _, field := range fields {
		raw, _ := json.Marshal(ok)
		updates[field] = credprotect.FieldObservation{Evaluation: credprotect.ObservationEvaluated, Value: raw, ObservedAt: time.Now().UTC()}
	}
	seedAPIObservationUpdates(t, pool, id, consumer, updates)
}
func seedAPIObservationUpdates(t *testing.T, pool *pgxpool.Pool, id uuid.UUID, consumer string, updates map[string]credprotect.FieldObservation) {
	t.Helper()
	ctx := context.Background()
	var credential uuid.UUID
	err := pool.QueryRow(ctx, `SELECT id FROM credentials WHERE scope='host' AND scope_id=$1 AND name='api-observation-fixture'`, id).Scan(&credential)
	if err == pgx.ErrNoRows {
		credential = uuid.New()
		_, err = pool.Exec(ctx, `INSERT INTO credentials(id,name,scope,scope_id,username,auth_method,encrypted_password,is_active,created_by) SELECT $1,'api-observation-fixture','host',id,'ops','password',decode('01','hex'),true,created_by FROM hosts WHERE id=$2`, credential, id)
	}
	if err != nil {
		t.Fatal(err)
	}
	table := "host_system_info"
	kind := credprotect.ObservationDiscovery
	if consumer == "collector" {
		table = "host_intelligence_state"
		kind = credprotect.ObservationCollector
	}
	if consumer == "scheduled" {
		table = "host_liveness"
		kind = credprotect.ObservationScheduled
	}
	store := credprotect.New(pool)
	origin, err := store.CaptureObservation(ctx, credprotect.ObservationSelection{HostID: id, CredentialID: credential, Consumer: kind})
	if err != nil {
		t.Fatal(err)
	}
	err = store.WithObservationWrite(ctx, origin, func(w credprotect.ObservationWrite) error {
		if consumer == "discovery" {
			if _, e := w.DB().Exec(ctx, `INSERT INTO host_system_info(host_id,os_family,os_version,architecture,platform_identifier,collected_at) SELECT id,os_family,os_version,architecture,platform_identifier,coalesce(os_discovered_at,now()) FROM hosts WHERE id=$1 ON CONFLICT(host_id) DO NOTHING`, id); e != nil {
				return e
			}
		}
		var raw []byte
		if e := w.DB().QueryRow(ctx, `SELECT observation_state FROM `+table+` WHERE host_id=$1 FOR UPDATE`, id).Scan(&raw); e != nil {
			return e
		}
		state := credprotect.NewObservationState()
		if e := json.Unmarshal(raw, &state); e != nil {
			return e
		}
		merged, e := credprotect.MergeObservations(state, w, updates)
		if e != nil {
			return e
		}
		raw, e = json.Marshal(merged.State)
		if e != nil {
			return e
		}
		_, e = w.DB().Exec(ctx, `UPDATE `+table+` SET observation_state=$2 WHERE host_id=$1`, id, raw)
		return e
	})
	if err != nil {
		t.Fatal(err)
	}
}
func seedAPIStaleObservation(t *testing.T, pool *pgxpool.Pool, id uuid.UUID, consumer, field, reason string) {
	t.Helper()
	seedAPIObservationUpdates(t, pool, id, consumer, map[string]credprotect.FieldObservation{field: {Evaluation: credprotect.ObservationNotEvaluated, Reason: reason}})
}
