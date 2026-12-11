//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// @spec system-credential-protection
// @ac AC-110
func TestObservationReadMasksCurrentTarget(t *testing.T) {
	t.Run("system-credential-protection/AC-110", func(t *testing.T) {
		for _, change := range []string{"unchanged", "default_selection", "credential", "credential_aba", "endpoint", "endpoint_aba", "deleted"} {
			t.Run(change, func(t *testing.T) {
				f := newFixture(t)
				ctx := context.Background()
				host, cred := f.host(), f.cred("view-owner")
				origin, err := f.store.CaptureObservation(ctx, ObservationSelection{HostID: host, CredentialID: cred, Consumer: ObservationScheduled})
				if err != nil {
					t.Fatal(err)
				}
				var state ObservationState
				if err = f.store.WithObservationWrite(ctx, origin, func(w ObservationWrite) error {
					merged, e := MergeObservations(NewObservationState(), w, map[string]FieldObservation{"banner": {Evaluation: ObservationEvaluated, Value: json.RawMessage(`true`), ObservedAt: time.Now()}, "privilege": {Evaluation: ObservationEvaluated, Value: json.RawMessage(`true`), ObservedAt: time.Now()}})
					state = merged.State
					return e
				}); err != nil {
					t.Fatal(err)
				}
				switch change {
				case "default_selection":
					other := f.cred("next-owner")
					_, err = f.pool.Exec(ctx, `UPDATE credentials SET is_default=true WHERE id=$1`, other)
				case "credential", "credential_aba":
					_, err = f.pool.Exec(ctx, `UPDATE credentials SET username='changed' WHERE id=$1`, cred)
					if err == nil && change == "credential_aba" {
						_, err = f.pool.Exec(ctx, `UPDATE credentials SET username='view-owner' WHERE id=$1`, cred)
					}
				case "endpoint", "endpoint_aba":
					_, err = f.pool.Exec(ctx, `UPDATE hosts SET ip_address='192.0.2.11' WHERE id=$1`, host)
					if err == nil && change == "endpoint_aba" {
						_, err = f.pool.Exec(ctx, `UPDATE hosts SET ip_address='192.0.2.10' WHERE id=$1`, host)
					}
				case "deleted":
					_, err = f.pool.Exec(ctx, `UPDATE hosts SET deleted_at=now() WHERE id=$1`, host)
				}
				if err != nil {
					t.Fatal(err)
				}
				tx, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = tx.Rollback(ctx) }()
				view, err := ReadObservationView(ctx, tx, host, ObservationScheduled, state)
				if err != nil {
					t.Fatal(err)
				}
				accountOK := change == "unchanged" || change == "default_selection"
				endpointOK := accountOK || change == "credential" || change == "credential_aba"
				if view["privilege"].ValueCurrent != accountOK || view["privilege"].AttemptCurrent != accountOK || view["banner"].ValueCurrent != endpointOK {
					t.Fatal("read relabeled old observation", change, view)
				}
				if view["privilege"].Field.ObservedAt == nil || view["privilege"].Field.ValueOrigin.CredentialID != cred {
					t.Fatal("read discarded historical attribution")
				}
				foreign, err := ReadObservationView(ctx, tx, uuid.New(), ObservationScheduled, state)
				if err != nil {
					t.Fatal(err)
				}
				if foreign["privilege"].ValueCurrent || foreign["banner"].ValueCurrent {
					t.Fatal("foreign host accepted provenance")
				}
				var unsealed ObservationOrigin
				raw, _ := json.Marshal(state.Fields["privilege"].ValueOrigin)
				if json.Unmarshal(raw, &unsealed) == nil {
					t.Fatal("read provenance minted capability")
				}
			})
		}
	})
}

type observationCountingReader struct {
	pgx.Tx
	queries int
}

func (q *observationCountingReader) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	q.queries++
	return q.Tx.Query(ctx, sql, args...)
}
func (q *observationCountingReader) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	q.queries++
	return q.Tx.QueryRow(ctx, sql, args...)
}

// @spec api-hosts
// @ac AC-27
func TestObservationViewsBatchMetadata(t *testing.T) {
	t.Run("api-hosts/AC-27", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		cred := f.cred("batch-view")
		requests := []ObservationViewRequest{}
		for range 6 {
			host := f.host()
			origin, err := f.store.CaptureObservation(ctx, ObservationSelection{HostID: host, CredentialID: cred, Consumer: ObservationScheduled})
			if err != nil {
				t.Fatal(err)
			}
			p := origin.Provenance()
			state := NewObservationState()
			state.Fields["privilege"] = ObservedField{Generation: p.Generation, Evaluation: ObservationEvaluated, AttemptOrigin: p, ValueOrigin: &p, ObservedAt: &p.CapturedAt, Value: json.RawMessage(`true`)}
			requests = append(requests, ObservationViewRequest{HostID: host, Consumer: ObservationScheduled, State: state})
		}
		tx, err := f.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		q := &observationCountingReader{Tx: tx}
		views, err := ReadObservationViews(ctx, q, requests)
		if err != nil {
			t.Fatal(err)
		}
		if len(views) != len(requests) || q.queries > 2 {
			t.Fatal("read views used per-host metadata queries", len(views), q.queries)
		}
		for _, view := range views {
			if !view["privilege"].ValueCurrent {
				t.Fatal("current batch fact masked")
			}
		}
	})
}
