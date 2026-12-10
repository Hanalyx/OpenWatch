//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type evidenceDB struct {
	TxBeginner
	mode              string
	acquired, release chan struct{}
	once              sync.Once
}

func (d *evidenceDB) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, e := d.TxBeginner.Begin(ctx)
	if e != nil {
		return nil, e
	}
	return &evidenceTx{Tx: tx, d: d}, nil
}

type evidenceTx struct {
	pgx.Tx
	d *evidenceDB
}

var errEvidenceCommit = errors.New("injected settlement commit failure")

func (t *evidenceTx) Commit(ctx context.Context) error {
	if t.d.mode == "before" {
		_ = t.Tx.Rollback(ctx)
		return errEvidenceCommit
	}
	e := t.Tx.Commit(ctx)
	if e != nil {
		return e
	}
	if t.d.mode == "uncertain" {
		return errEvidenceCommit
	}
	return nil
}
func (t *evidenceTx) Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	tag, e := t.Tx.Exec(ctx, sql, args...)
	if e == nil && t.d.acquired != nil && strings.Contains(sql, "SELECT pg_advisory_xact_lock(") {
		t.d.once.Do(func() {
			close(t.d.acquired)
			select {
			case <-t.d.release:
			case <-ctx.Done():
			}
		})
	}
	return tag, e
}
func evidenceOrdinary(t *testing.T, f *fixture, p PreparedAuthentication) Submission {
	t.Helper()
	s := boundReserve(t, f, p, KindVerification)
	f.settle(s.ID, OutcomeVerified)
	return boundReserve(t, f, p, KindOrdinary)
}

// @spec system-credential-protection
// @ac AC-104
func TestSettlementOverrideEvidence(t *testing.T) {
	t.Run("system-credential-protection/AC-104", func(t *testing.T) {
		for _, override := range []bool{false, true} {
			for _, late := range []bool{false, true} {
				t.Run("timely-late-duplicate", func(t *testing.T) {
					f, _, p := accountFixture(t)
					s := evidenceOrdinary(t, f, p)
					if override {
						if e := f.store.Override(context.Background(), s.ID, f.user, "explicit test override", true); e != nil {
							t.Fatal(e)
						}
					}
					if late {
						f.clock.Advance(2 * time.Minute)
					}
					r, e := f.store.Settle(context.Background(), s.ID, OutcomeVerified)
					if e != nil || r.Overridden != override || r.Late != late || !r.Released || r.Duplicate {
						t.Fatalf("override=%v late=%v result=%+v err=%v", override, late, r, e)
					}
					d, e := f.store.Settle(context.Background(), s.ID, OutcomeVerified)
					if e != nil || d.Overridden != override || !d.Duplicate || d.Released || d.Late {
						t.Fatalf("duplicate=%+v err=%v", d, e)
					}
				})
			}
		}
		for _, mode := range []string{"before", "uncertain"} {
			t.Run("commit-"+mode, func(t *testing.T) {
				f, _, p := accountFixture(t)
				s := evidenceOrdinary(t, f, p)
				if e := f.store.Override(context.Background(), s.ID, f.user, "commit test override", true); e != nil {
					t.Fatal(e)
				}
				fail := New(&evidenceDB{TxBeginner: f.pool, mode: mode}, WithClock(f.clock))
				r, e := fail.Settle(context.Background(), s.ID, OutcomeVerified)
				if !errors.Is(e, errEvidenceCommit) || !reflect.DeepEqual(r, Result{}) {
					t.Fatalf("failed commit leaked receipt: %+v %v", r, e)
				}
				final, e := f.store.Settle(context.Background(), s.ID, OutcomeVerified)
				if e != nil || !final.Overridden || final.Duplicate != (mode == "uncertain") {
					t.Fatalf("later committed read: %+v %v", final, e)
				}
			})
		}
		for _, first := range []string{"override", "settle"} {
			t.Run("lock-order-"+first, func(t *testing.T) {
				f, _, p := accountFixture(t)
				s := evidenceOrdinary(t, f, p)
				gate := &evidenceDB{TxBeginner: f.pool, acquired: make(chan struct{}), release: make(chan struct{})}
				store := New(gate, WithClock(f.clock))
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				type answer struct {
					result Result
					err    error
				}
				a := make(chan answer, 1)
				b := make(chan answer, 1)
				go func() {
					if first == "override" {
						a <- answer{err: store.Override(ctx, s.ID, f.user, "ordered test override", true)}
					} else {
						r, e := store.Settle(ctx, s.ID, OutcomeVerified)
						a <- answer{r, e}
					}
				}()
				select {
				case <-gate.acquired:
				case <-ctx.Done():
					t.Fatal("first operation did not take username lock")
				}
				go func() {
					if first == "override" {
						r, e := f.store.Settle(ctx, s.ID, OutcomeVerified)
						b <- answer{r, e}
					} else {
						b <- answer{err: f.store.Override(ctx, s.ID, f.user, "ordered test override", true)}
					}
				}()
				select {
				case <-b:
					close(gate.release)
					t.Fatal("second operation escaped held username lock")
				case <-time.After(30 * time.Millisecond):
				}
				close(gate.release)
				left, right := <-a, <-b
				if left.err != nil || right.err != nil {
					t.Fatalf("ordered operations: %v %v", left.err, right.err)
				}
				r := left.result
				if first == "override" {
					r = right.result
				}
				if r.Overridden != (first == "override") || !r.Released || r.Late {
					t.Fatalf("serialized evidence: %+v", r)
				}
				var recorded bool
				if e := f.pool.QueryRow(ctx, `SELECT overridden_at IS NOT NULL FROM credprotect_submissions WHERE id=$1`, s.ID).Scan(&recorded); e != nil || recorded != r.Overridden {
					t.Fatalf("row/result mismatch: %v %v", recorded, e)
				}
			})
		}
	})
}
