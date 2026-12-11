//go:build openwatch_adapter_fixture

package credprotect

import (
	"context"
	"errors"
	"testing"
	"time"
)

// @spec system-credential-protection
// @ac AC-109
func TestReadBudgetSharedRecording(t *testing.T) {
	t.Run("system-credential-protection/AC-109", func(t *testing.T) {
		clock := &fakeClock{t: time.Now()}
		b, err := newReadBudget(context.Background(), time.Minute, clock.Now, false)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		n := 0
		record := func(d time.Duration) error {
			return b.Record(func(ctx context.Context) error {
				n++
				if _, ok := ctx.Deadline(); !ok {
					t.Fatal("unbounded recording")
				}
				clock.Advance(d)
				return nil
			})
		}
		if err = record(6 * time.Second); err != nil {
			t.Fatal(err)
		}
		if err = record(4 * time.Second); err != nil {
			t.Fatal(err)
		}
		if err = record(time.Second); !errors.Is(err, context.DeadlineExceeded) || n != 2 {
			t.Fatalf("renewed ledger: calls=%d err=%v", n, err)
		}
	})
}

// @spec services-connectivity-config
// @ac AC-07
func TestReadBudgetOneWindow(t *testing.T) {
	t.Run("services-connectivity-config/AC-07", func(t *testing.T) {
		clock := &fakeClock{t: time.Now()}
		b, err := newReadBudget(context.Background(), time.Minute, clock.Now, false)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		w, err := b.Window()
		if err != nil {
			t.Fatal(err)
		}
		clock.Advance(30 * time.Second)
		if err = w.CheckStart(context.Background()); !errors.Is(err, ErrAdmissionWindowExpired) {
			t.Fatalf("old window still admits: %v", err)
		}
		if _, err = b.Window(); !errors.Is(err, ErrAdmissionWindowExpired) {
			t.Fatalf("window renewed: %v", err)
		}
		short, err := NewReadBudget(context.Background(), RecordingReserve)
		if err != nil {
			t.Fatal(err)
		}
		defer short.Close()
		if _, err = short.Window(); !errors.Is(err, ErrAdmissionWindowExpired) {
			t.Fatalf("reserve equality admitted: %v", err)
		}
	})
}

// @spec system-credential-protection
// @ac AC-109
func TestReadBudgetCancellationAndFinish(t *testing.T) {
	t.Run("system-credential-protection/AC-109", func(t *testing.T) {
		parent, cancel := context.WithCancel(context.Background())
		b, err := NewReadBudget(parent, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		cancel()
		if _, err = b.Window(); !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		if err = b.Record(func(ctx context.Context) error {
			if ctx.Err() != nil {
				t.Fatal("record inherited cancellation", ctx.Err())
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		b.FinishWork()
		if _, err = b.Window(); err == nil {
			t.Fatal("finished work admitted")
		}
	})
}
