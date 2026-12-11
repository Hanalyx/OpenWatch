package collector

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/db/dbtest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func collectorOriginFixture(t *testing.T) (*pgxpool.Pool, *credprotect.Store, func() credprotect.ObservationOrigin, uuid.UUID) {
	t.Helper()
	pool := dbtest.FreshPool(t)
	user, host, credential := uuid.New(), uuid.New(), uuid.New()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO users(id,username,email,password_hash) VALUES($1,$2,$3,'fixture')`, []any{user, "collector-" + user.String(), user.String() + "@example.com"}},
		{`INSERT INTO hosts(id,hostname,ip_address,created_by) VALUES($1,'collector','192.0.2.20',$2)`, []any{host, user}},
		{`INSERT INTO credentials(id,scope,name,username,auth_method,encrypted_password,is_active,created_by) VALUES($1,'system','metadata-only','ops','password',decode('01','hex'),true,$2)`, []any{credential, user}},
	} {
		if _, err := pool.Exec(context.Background(), q.sql, q.args...); err != nil {
			t.Fatal(err)
		}
	}
	store := credprotect.New(pool)
	capture := func() credprotect.ObservationOrigin {
		o, err := store.CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: host, CredentialID: credential, Consumer: credprotect.ObservationCollector})
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	return pool, store, capture, host
}
func observedValue(t *testing.T, v any, at time.Time) credprotect.FieldObservation {
	t.Helper()
	raw, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return credprotect.FieldObservation{Evaluation: credprotect.ObservationEvaluated, Value: raw, ObservedAt: at}
}
func skippedValue() credprotect.FieldObservation {
	return credprotect.FieldObservation{Evaluation: credprotect.ObservationNotEvaluated, Reason: "no_profile"}
}
func savedCollector(t *testing.T, pool *pgxpool.Pool, host uuid.UUID) (Snapshot, credprotect.ObservationState, map[string]snapFreshnessEntry) {
	t.Helper()
	var raw, state, fresh []byte
	if err := pool.QueryRow(context.Background(), `SELECT snapshot,observation_state,category_freshness FROM host_intelligence_state WHERE host_id=$1`, host).Scan(&raw, &state, &fresh); err != nil {
		t.Fatal(err)
	}
	var snap Snapshot
	var metadata credprotect.ObservationState
	var ages map[string]snapFreshnessEntry
	for _, entry := range []struct {
		raw []byte
		out any
	}{{raw, &snap}, {state, &metadata}, {fresh, &ages}} {
		if err := json.Unmarshal(entry.raw, entry.out); err != nil {
			t.Fatal(err)
		}
	}
	return snap, metadata, ages
}

// @spec system-os-intelligence
// @ac AC-24
func TestCollectorObservationPartialPreservation(t *testing.T) {
	t.Run("system-os-intelligence/AC-24", func(t *testing.T) {
		pool, store, capture, host := collectorOriginFixture(t)
		svc := NewService(pool, nil, nil)
		first := time.Now().Add(-time.Hour).UTC()
		days := 30
		initial := map[string]credprotect.FieldObservation{
			"users.passwd":                observedValue(t, map[string]UserSnapshot{"ops": {UID: 1001, Shell: "/bin/bash"}}, first),
			"users.shadow":                observedValue(t, map[string]UserSnapshot{"ops": {UID: 1001, Locked: true, MaxDays: &days}}, first),
			"config:/etc/passwd":          observedValue(t, "old-passwd", first),
			"config:/etc/shadow":          observedValue(t, "old-shadow", first),
			"config:/etc/sudoers":         observedValue(t, "old-sudoers", first),
			"config:/etc/ssh/sshd_config": observedValue(t, "old-sshd", first),
			"reboot":                      observedValue(t, true, first),
		}
		if _, err := svc.persistObservation(context.Background(), store, capture(), initial); err != nil {
			t.Fatal(err)
		}
		before, _, priorFresh := savedCollector(t, pool, host)
		newer := map[string]credprotect.FieldObservation{
			"users.passwd": observedValue(t, map[string]UserSnapshot{"ops": {UID: 1001, Shell: "/bin/zsh"}}, time.Now()),
			"users.shadow": skippedValue(), "config:/etc/shadow": skippedValue(), "reboot": skippedValue(),
			"config:/etc/passwd": observedValue(t, "new-passwd", time.Now()),
		}
		events, err := svc.persistObservation(context.Background(), store, capture(), newer)
		if err != nil {
			t.Fatal(err)
		}
		after, state, fresh := savedCollector(t, pool, host)
		if after.Users["ops"].Shell != "/bin/zsh" || !after.Users["ops"].Locked || after.Users["ops"].MaxDays == nil || *after.Users["ops"].MaxDays != days {
			t.Fatal("passwd read erased unread shadow facts")
		}
		if after.ConfigHashes["/etc/shadow"] != before.ConfigHashes["/etc/shadow"] || after.ConfigHashes["/etc/passwd"] != "new-passwd" || !after.RebootRequired {
			t.Fatal("partial read erased config or reboot facts")
		}
		if fresh["users"].Status != "stale" || !fresh["users"].ObservedAt.Equal(priorFresh["users"].ObservedAt) || fresh["config_hashes"].Status != "stale" {
			t.Fatal("partial coverage freshened a whole category")
		}
		if state.Fields["users.shadow"].ObservedAt == nil || !state.Fields["users.shadow"].ObservedAt.Equal(first) {
			t.Fatal("skip renewed shadow age")
		}
		for _, event := range events {
			if event.Code == CodeAccountUserUnlocked || event.Code == CodeAccountPasswordExpired || event.Code == CodeSystemRebootRequired {
				t.Fatal("skip emitted a false event", event.Code)
			}
		}
	})
}

// @spec system-os-intelligence
// @ac AC-24
func TestCollectorObservationOrderAndRollback(t *testing.T) {
	t.Run("system-os-intelligence/AC-24", func(t *testing.T) {
		pool, store, capture, host := collectorOriginFixture(t)
		svc := NewService(pool, nil, nil)
		if _, err := svc.persistObservation(context.Background(), store, capture(), map[string]credprotect.FieldObservation{"packages": observedValue(t, map[string]string{"one": "1"}, time.Now())}); err != nil {
			t.Fatal(err)
		}
		older, newer := capture(), capture()
		if _, err := svc.persistObservation(context.Background(), store, newer, map[string]credprotect.FieldObservation{"packages": skippedValue()}); err != nil {
			t.Fatal(err)
		}
		events, err := svc.persistObservation(context.Background(), store, older, map[string]credprotect.FieldObservation{"packages": observedValue(t, map[string]string{"one": "old"}, time.Now())})
		if err != nil || len(events) != 0 {
			t.Fatal("old result emitted events", err)
		}
		snapshot, _, fresh := savedCollector(t, pool, host)
		if snapshot.Packages["one"] != "1" || fresh["packages"].Status != "stale" {
			t.Fatal("old success replaced newer refusal")
		}
		if _, err = pool.Exec(context.Background(), `CREATE FUNCTION reject_collector_event() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'injected event failure'; END $$; CREATE TRIGGER reject_collector_event BEFORE INSERT ON host_intelligence_events FOR EACH ROW EXECUTE FUNCTION reject_collector_event()`); err != nil {
			t.Fatal(err)
		}
		_, before, _ := savedCollector(t, pool, host)
		rawBefore, _ := json.Marshal(before)
		if _, err = svc.persistObservation(context.Background(), store, capture(), map[string]credprotect.FieldObservation{"packages": observedValue(t, map[string]string{"one": "2"}, time.Now())}); err == nil {
			t.Fatal("event failure committed state")
		}
		snapshot, after, _ := savedCollector(t, pool, host)
		rawAfter, _ := json.Marshal(after)
		if snapshot.Packages["one"] != "1" || string(rawAfter) != string(rawBefore) {
			t.Fatal("projection survived failed atomic event")
		}
	})
}

// @spec system-os-intelligence
// @ac AC-24
func TestCollectorRefusalPreservesObservationAge(t *testing.T) {
	t.Run("system-os-intelligence/AC-24", func(t *testing.T) {
		pool, store, capture, host := collectorOriginFixture(t)
		svc := NewService(pool, nil, nil)
		ctx := context.Background()
		at := time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond)
		if _, err := svc.persistObservation(ctx, store, capture(), map[string]credprotect.FieldObservation{"packages": observedValue(t, map[string]string{"sudo": "1"}, at)}); err != nil {
			t.Fatal(err)
		}
		before, _, _ := savedCollector(t, pool, host)
		if _, err := svc.persistObservation(ctx, store, capture(), map[string]credprotect.FieldObservation{"packages": skippedValue()}); err != nil {
			t.Fatal(err)
		}
		after, metadata, fresh := savedCollector(t, pool, host)
		var stored time.Time
		if err := pool.QueryRow(ctx, `SELECT collected_at FROM host_intelligence_state WHERE host_id=$1`, host).Scan(&stored); err != nil {
			t.Fatal(err)
		}
		if !after.CollectedAt.Equal(before.CollectedAt) || !stored.Equal(before.CollectedAt) || !fresh["packages"].ObservedAt.Equal(at) {
			t.Fatal("refused read renewed observation age")
		}
		if metadata.Fields["packages"].Evaluation != credprotect.ObservationNotEvaluated || fresh["packages"].Status != "stale" {
			t.Fatal("refusal did not record attempt")
		}
	})
}
