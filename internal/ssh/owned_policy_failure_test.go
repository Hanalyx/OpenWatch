package ssh

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Cancel after the fresh contention observation commits. The policy must
// distinguish this caller cancellation from its own admission timer.
type contentionStatusDB struct {
	credprotect.TxBeginner
	observations atomic.Int32
	cancel       context.CancelFunc
}

func (d *contentionStatusDB) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, e := d.TxBeginner.Begin(ctx)
	if e != nil {
		return nil, e
	}
	return &contentionStatusTx{Tx: tx, db: d}, nil
}

type contentionStatusTx struct {
	pgx.Tx
	db     *contentionStatusDB
	status bool
}

func (t *contentionStatusTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Contains(sql, "LEFT JOIN credprotect_owner_registrations o") {
		t.status = true
	}
	return t.Tx.Query(ctx, sql, args...)
}

func (t *contentionStatusTx) Commit(ctx context.Context) error {
	if e := t.Tx.Commit(ctx); e != nil {
		return e
	}
	if t.status && t.db.observations.Add(1) == 2 {
		t.db.cancel()
	}
	return nil
}

// @spec system-credential-protection
// @ac AC-99
func TestOwnedContentionFailure(t *testing.T) {
	t.Run("system-credential-protection/AC-99", func(t *testing.T) {
		for _, stop := range []string{"admission-expiry", "caller-cancel"} {
			t.Run(stop, func(t *testing.T) {
				f, p, _, got := attemptProbe(t)
				attemptSeedActive(t, f, p)
				store := f.store
				held, e := store.Reserve(context.Background(), credprotect.Request{Authentication: p, Kind: credprotect.KindOrdinary, Stage: "ssh", Owner: f.owner, TTL: time.Minute})
				if e != nil {
					t.Fatal(e)
				}
				defer func() {
					if _, err := store.Settle(context.Background(), held.ID, credprotect.OutcomeNotSubmitted); err != nil {
						t.Error(err)
					}
				}()
				status, e := store.Status(context.Background(), p)
				if e != nil || status.Recovery.Ordinary.State != credprotect.RecoveryContention || !reflect.DeepEqual(status.Recovery.Ordinary.Blocking, []uuid.UUID{held.ID}) {
					t.Fatalf("missing live holder: %+v %v", status.Recovery.Ordinary, e)
				}
				var before int
				if e = f.pool.QueryRow(context.Background(), `SELECT count(*) FROM credprotect_submissions`).Scan(&before); e != nil {
					t.Fatal(e)
				}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				var hook *contentionStatusDB
				want := credprotect.FailureSlotBusy
				if stop == "caller-cancel" {
					want = credprotect.FailureCanceled
					hook = &contentionStatusDB{TxBeginner: f.pool, cancel: cancel}
					f.store = credprotect.New(hook)
				}
				connector, e := NewProtectedConnector(context.Background(), connectorDeps(f))
				if e != nil {
					t.Fatal(e)
				}
				window, e := credprotect.NewReadWindow(context.Background())
				if e != nil {
					t.Fatal(e)
				}
				client, report, e := connector.Connect(ctx, connectorRequest(f, PasswordOnly), window)
				if client != nil {
					_ = client.Close()
					t.Fatal("contention returned an owned client")
				}
				if stop == "caller-cancel" {
					if hook.observations.Load() != 2 || !errors.Is(ctx.Err(), context.Canceled) || !errors.Is(e, context.Canceled) {
						t.Fatalf("caller cancellation not observed at contention wait: %v", e)
					}
				} else if ctx.Err() != nil || !errors.Is(e, context.DeadlineExceeded) {
					t.Fatalf("admission timer changed caller lifetime: %v", e)
				}
				got.mu.Lock()
				tcp := got.connections
				got.mu.Unlock()
				if tcp != 0 || got.secretBearing() != 0 || len(report.Attempts) != 1 || report.Attempts[0].Result.Reserved {
					t.Fatalf("contention started transport or reserved: tcp=%d report=%+v", tcp, report)
				}
				var after int
				var slot, pending bool
				if err := f.pool.QueryRow(context.Background(), `SELECT count(*) FROM credprotect_submissions`).Scan(&after); err != nil {
					t.Fatal(err)
				}
				if err := f.pool.QueryRow(context.Background(), `SELECT slot_held,outcome IS NULL FROM credprotect_submissions WHERE id=$1`, held.ID).Scan(&slot, &pending); err != nil {
					t.Fatal(err)
				}
				if before != after || !slot || !pending {
					t.Fatal("refused attempt changed reservations or holder")
				}
				var failure *credprotect.AttemptFailure
				if !errors.As(e, &failure) || failure.Reason != want || !errors.Is(e, credprotect.ErrSlotBusy) || !reflect.DeepEqual(failure.Recovery, &status.Recovery.Ordinary) {
					t.Fatalf("policy reason or blocking details lost: failure=%+v detail=%+v want=%s", failure, failure.Recovery, want)
				}
				if report.Attempts[0].Failure != failure {
					t.Fatal("report changed authoritative policy failure")
				}
			})
		}
	})
}

// @spec system-credential-protection
// @ac AC-103
func TestOwnedPolicyFailureMapping(t *testing.T) {
	t.Run("system-credential-protection/AC-103", func(t *testing.T) {
		detail := &credprotect.OperationRecovery{State: credprotect.RecoveryContention, Refusal: credprotect.AdmissionSlotBusy, Blocking: []uuid.UUID{uuid.New()}}
		for _, tc := range []struct {
			name   string
			reason credprotect.FailureReason
			cause  error
		}{
			{"loop-expiry", credprotect.FailureSlotBusy, errors.Join(credprotect.ErrAdmissionWindowExpired, context.DeadlineExceeded)},
			{"pause-expiry", credprotect.FailureSlotBusy, context.DeadlineExceeded},
			{"pause-cancel-at-expiry", credprotect.FailureSlotBusy, context.Canceled},
			{"caller-cancel", credprotect.FailureCanceled, context.Canceled},
		} {
			t.Run(tc.name, func(t *testing.T) {
				failure := credprotect.NewAttemptFailure(tc.reason, errors.Join(credprotect.ErrSlotBusy, tc.cause), detail)
				input := fmt.Errorf("%w: %w", ErrProtected, failure)
				mapped := ownedError(input)
				var actual *credprotect.AttemptFailure
				if !errors.As(mapped, &actual) || actual.Reason != tc.reason || !reflect.DeepEqual(actual.Recovery, detail) {
					t.Fatalf("typed policy refusal changed: reason=%s detail=%+v", credprotect.RefusalReason(mapped), actual.Recovery)
				}
				if mapped != input || actual != failure || ownedError(mapped) != mapped || !errors.Is(mapped, ErrProtected) || !errors.Is(mapped, tc.cause) || !errors.Is(mapped, credprotect.ErrSlotBusy) {
					t.Fatal("mapping lost wrapper, cause or failure identity")
				}
				var report ConnectReport
				addConnectAttempt(&report, credprotect.SecretPassword, ProtectedResult{}, mapped)
				if report.Attempts[0].Failure != failure {
					t.Fatal("report replaced policy diagnostics")
				}
				unrecorded := ownedError(errors.Join(input, ErrNotRecorded))
				if credprotect.RefusalReason(unrecorded) != credprotect.FailureNotRecorded || !errors.Is(unrecorded, failure) || !errors.Is(unrecorded, ErrNotRecorded) {
					t.Fatal("typed refusal hid recording failure")
				}
			})
		}
		for _, tc := range []struct {
			name   string
			cause  error
			reason credprotect.FailureReason
		}{
			{"raw-cancel", errors.Join(ErrConnect, context.Canceled), credprotect.FailureCanceled},
			{"raw-deadline", errors.Join(ErrDialTimeout, context.DeadlineExceeded), credprotect.FailureCanceled},
			{"raw-admission", errors.Join(credprotect.ErrAdmissionWindowExpired, context.DeadlineExceeded), credprotect.FailureAdmissionExpired},
			{"transport-timer", ErrDialTimeout, credprotect.FailureTransport},
		} {
			t.Run(tc.name, func(t *testing.T) {
				mapped := ownedError(tc.cause)
				if credprotect.RefusalReason(mapped) != tc.reason || !errors.Is(mapped, tc.cause) {
					t.Fatalf("raw error mapping changed: %v", mapped)
				}
			})
		}
	})
}
