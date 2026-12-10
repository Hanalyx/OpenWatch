//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// @spec system-credential-protection
// @ac AC-81
func TestAccountClassificationHistory(t *testing.T) {
	t.Run("system-credential-protection/AC-81", func(t *testing.T) {
		f := newFixture(t)
		h, c := f.host(), f.cred("ops")
		ctx := context.Background()
		a, err := f.store.PrepareAccount(ctx, h, c)
		if err != nil {
			t.Fatal(err)
		}
		var head uuid.UUID
		for i, to := range []Target{{Scope: ScopeLocal}, {Scope: ScopeUnconfirmed}, {Scope: ScopeLocal}} {
			if i == 2 {
				if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='B' WHERE id=$1`, h); err != nil {
					t.Fatal(err)
				}
				a, err = f.store.PrepareAccount(ctx, h, c)
				if err != nil {
					t.Fatal(err)
				}
			}
			change, err := f.store.Store.Classify(ctx, ClassificationRequest{Account: a, To: to, ExpectedHead: head, Actor: ClassificationActor{Type: "operator", ID: f.user}, Basis: "history acceptance"})
			if err != nil {
				t.Fatalf("classification must commit event, head and class atomically: %v", err)
			}
			if change.EventID == uuid.Nil || change.PreviousEvent != head || change.Sequence != int64(i+1) {
				t.Fatalf("broken chain at step %d: %+v", i, change)
			}
			head = change.EventID
			state, err := f.store.Classification(ctx, a)
			if err != nil {
				t.Fatal(err)
			}
			if state.HeadID != head || state.Sequence != int64(i+1) || state.Present != (to.Scope != ScopeUnconfirmed) {
				t.Fatalf("head lost through unconfirmed: %+v", state)
			}
		}
		if f.count(`SELECT count(*) FROM credprotect_classification_events WHERE credential_id=$1`, c) != 3 {
			t.Fatal("history not retained")
		}
	})
}

type classificationWriteFault struct {
	pool  *pgxpool.Pool
	match string
}
type classificationWriteTx struct {
	pgx.Tx
	match string
}

func (f classificationWriteFault) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &classificationWriteTx{Tx: tx, match: f.match}, nil
}
func (tx *classificationWriteTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	if strings.Contains(sql, tx.match) {
		return pgconn.CommandTag{}, errors.New("injected classification write failure")
	}
	return tx.Tx.Exec(ctx, sql, args...)
}

// @spec system-credential-protection
// @ac AC-81
func TestClassificationAtomicFailuresAndLostReply(t *testing.T) {
	t.Run("system-credential-protection/AC-81", func(t *testing.T) {
		for _, point := range []string{"events", "heads insert", "heads update", "class insert", "class delete", "commit", "lost reply"} {
			t.Run(point, func(t *testing.T) {
				f, _, p := accountFixture(t)
				ctx := context.Background()
				req := ClassificationRequest{Account: p.Account(), To: Target{Scope: ScopeLocal}, Actor: ClassificationActor{Type: "operator", ID: f.user}, Basis: "atomic failure"}
				existing := point == "heads update" || point == "class delete"
				if existing {
					first := bindClass(t, f, p.Account(), Target{Scope: ScopeLocal})
					req.ExpectedHead = first.EventID
					if point == "class delete" {
						req.To = Target{Scope: ScopeUnconfirmed}
					}
				}
				before, err := f.store.Classification(ctx, p.Account())
				if err != nil {
					t.Fatal(err)
				}
				count := f.count(`SELECT count(*) FROM credprotect_classification_events WHERE credential_id=$1`, p.Account().credential)
				var db *Store
				if point == "commit" || point == "lost reply" {
					db = New(commitFault{pool: f.pool, afterCommit: point == "lost reply"}, WithClock(f.clock), WithProcesses(f.procs))
				} else {
					match := map[string]string{"events": "INSERT INTO credprotect_classification_events", "heads insert": "INSERT INTO credprotect_classification_heads", "heads update": "UPDATE credprotect_classification_heads", "class insert": "INSERT INTO credprotect_credential_classes", "class delete": "DELETE FROM credprotect_credential_classes"}[point]
					db = New(classificationWriteFault{pool: f.pool, match: match}, WithClock(f.clock), WithProcesses(f.procs))
				}
				change, err := db.Classify(ctx, req)
				if err == nil || change.EventID != uuid.Nil {
					t.Fatal("failed/uncertain action returned usable result")
				}
				after, err := f.store.Classification(ctx, p.Account())
				if err != nil {
					t.Fatal(err)
				}
				if point == "lost reply" {
					if after.HeadID == uuid.Nil || f.count(`SELECT count(*) FROM credprotect_classification_events WHERE credential_id=$1`, p.Account().credential) != count+1 {
						t.Fatal("lost acknowledgment lost committed history")
					}
					if _, err := f.store.Store.Classify(ctx, req); !errors.Is(err, ErrClassificationChanged) {
						t.Fatalf("lost-reply repeat was not refused: %v", err)
					}
				} else if !reflect.DeepEqual(before, after) || f.count(`SELECT count(*) FROM credprotect_classification_events WHERE credential_id=$1`, p.Account().credential) != count {
					t.Fatal("partial class/event/head survived failed transaction")
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-81
func TestClassificationHistoryDatabaseGuards(t *testing.T) {
	t.Run("system-credential-protection/AC-81", func(t *testing.T) {
		f, _, p := accountFixture(t)
		ctx := context.Background()
		change := bindClass(t, f, p.Account(), Target{Scope: ScopeLocal})
		for _, sql := range []string{
			`UPDATE credprotect_classification_events SET basis='tamper' WHERE event_id=$1`,
			`DELETE FROM credprotect_classification_events WHERE event_id=$1`,
			`DELETE FROM credprotect_classification_heads WHERE last_event_id=$1`,
			`UPDATE credprotect_classification_heads SET credential_id=gen_random_uuid() WHERE last_event_id=$1`,
			`UPDATE credprotect_classification_heads SET last_sequence=last_sequence+1 WHERE last_event_id=$1`,
		} {
			if _, err := f.pool.Exec(ctx, sql, change.EventID); err == nil {
				t.Errorf("history guard accepted %s", sql)
			}
		}
		other := accountAuth(t, f, p.Account().host, "other", "other-password")
		otherChange := bindClass(t, f, other.Account(), Target{Scope: ScopeLocal})
		if _, err := f.pool.Exec(ctx, `UPDATE credprotect_credential_classes SET classification_event_id=$2 WHERE credential_id=$1`, p.Account().credential, otherChange.EventID); err == nil {
			t.Fatal("class references another credential's event")
		}
	})
}

type classificationReadGate struct {
	pool    *pgxpool.Pool
	entered chan struct{}
	proceed chan struct{}
}
type classificationReadTx struct {
	pgx.Tx
	gate *classificationReadGate
	seen bool
}
type classificationReadRow struct {
	pgx.Row
	gate *classificationReadGate
	ctx  context.Context
}

func (g *classificationReadGate) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := g.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return &classificationReadTx{Tx: tx, gate: g}, nil
}
func (tx *classificationReadTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	row := tx.Tx.QueryRow(ctx, sql, args...)
	if !tx.seen && strings.Contains(sql, "credprotect_classification_heads") {
		tx.seen = true
		return classificationReadRow{Row: row, gate: tx.gate, ctx: ctx}
	}
	return row
}
func (row classificationReadRow) Scan(dest ...any) error {
	err := row.Row.Scan(dest...)
	row.gate.entered <- struct{}{}
	select {
	case <-row.gate.proceed:
		return err
	case <-row.ctx.Done():
		return row.ctx.Err()
	}
}

// @spec system-credential-protection
// @ac AC-81
func TestClassificationConcurrentProvisionalRead(t *testing.T) {
	t.Run("system-credential-protection/AC-81", func(t *testing.T) {
		f, _, a := accountFixture(t)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		otherHost := f.host()
		if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='B' WHERE id=$1`, otherHost); err != nil {
			t.Fatal(err)
		}
		b := refreshAuth(t, f, otherHost, a.Account().credential)
		gate := &classificationReadGate{pool: f.pool, entered: make(chan struct{}, 1), proceed: make(chan struct{})}
		pending := New(gate, WithClock(f.clock), WithProcesses(f.procs))
		done := make(chan error, 1)
		go func() {
			_, err := pending.Classify(ctx, ClassificationRequest{Account: b.Account(), To: Target{Scope: ScopeLocal}, Actor: ClassificationActor{Type: "operator", ID: f.user}, Basis: "concurrent preview"})
			done <- err
		}()
		select {
		case <-gate.entered:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		bindClass(t, f, a.Account(), Target{Scope: ScopeLocal})
		close(gate.proceed)
		if err := <-done; !errors.Is(err, ErrClassificationChanged) {
			t.Fatalf("concurrent committed head was mistaken for damaged history: %v", err)
		}
		if f.count(`SELECT count(*) FROM credprotect_classification_events WHERE credential_id=$1`, a.Account().credential) != 1 {
			t.Fatal("stale preview appended a classification")
		}
	})
}

// @spec system-credential-protection
// @ac AC-72
func TestClassificationConcurrentAbsentRow(t *testing.T) {
	t.Run("system-credential-protection/AC-72", func(t *testing.T) {
		f, _, a := accountFixture(t)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		h := f.host()
		if _, err := f.pool.Exec(ctx, `UPDATE hosts SET username='B' WHERE id=$1`, h); err != nil {
			t.Fatal(err)
		}
		b := refreshAuth(t, f, h, a.Account().credential)
		gate := &classificationReadGate{pool: f.pool, entered: make(chan struct{}, 2), proceed: make(chan struct{})}
		store := New(gate, WithClock(f.clock), WithProcesses(f.procs))
		done := make(chan error, 2)
		for _, account := range []AccountSnapshot{a.Account(), b.Account()} {
			go func() {
				_, err := store.Classify(ctx, ClassificationRequest{Account: account, To: Target{Scope: ScopeLocal}, Actor: ClassificationActor{Type: "operator", ID: f.user}, Basis: "absent row race"})
				done <- err
			}()
		}
		for range 2 {
			select {
			case <-gate.entered:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		close(gate.proceed)
		wins := 0
		for range 2 {
			err := <-done
			if err == nil {
				wins++
			} else if !errors.Is(err, ErrClassificationChanged) {
				t.Fatalf("absent row race returned an untyped storage conflict: %v", err)
			}
		}
		if wins != 1 || f.count(`SELECT count(*) FROM credprotect_classification_events WHERE credential_id=$1`, a.Account().credential) != 1 {
			t.Fatal("absent classification row was not serialized")
		}
	})
}
