package credprotect

import (
	"context"
	"errors"
	"testing"
	"time"
)

// @spec system-kensa-executor
// @ac AC-35
func TestMutationOriginalBudget(t *testing.T) {
	t.Run("system-kensa-executor/AC-35", func(t *testing.T) {
		at := time.Now()
		now := at
		b, err := newMutationBudget(context.Background(), 5*time.Minute, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		bounds := b.Bounds()
		if bounds.End.Sub(bounds.Start) != 5*time.Minute || bounds.Work.Sub(bounds.Start) != 290*time.Second || bounds.PreEntry.Sub(bounds.Start) != 30*time.Second {
			t.Fatalf("wrong original bounds: %+v", bounds)
		}
		now = now.Add(31 * time.Second)
		if _, err = b.PreEntryWindow(); !errors.Is(err, ErrAdmissionWindowExpired) {
			t.Fatal("renewed pre-entry", err)
		}
		w, err := b.CommandWindow()
		if err != nil {
			t.Fatal("post-entry command lost operation budget", err)
		}
		if !w.value.workBefore.Equal(bounds.Work) {
			t.Fatal("reserve was subtracted twice")
		}
		now = bounds.Work
		if _, err = b.CommandWindow(); !errors.Is(err, ErrAdmissionWindowExpired) {
			t.Fatal("deadline equality admitted", err)
		}
		if b.Bounds() != bounds {
			t.Fatal("bounds changed")
		}
		for _, duration := range []time.Duration{0, 10 * time.Second, 301 * time.Second} {
			if _, err := NewMutationBudget(context.Background(), duration); err == nil {
				t.Errorf("accepted ceiling %s", duration)
			}
		}
	})
}

// @spec system-credential-protection
// @ac AC-114
func TestMutationSharedRecording(t *testing.T) {
	t.Run("system-credential-protection/AC-114", func(t *testing.T) {
		now := time.Now()
		b, err := newMutationBudget(context.Background(), time.Minute, func() time.Time { return now })
		if err != nil {
			t.Fatal(err)
		}
		defer b.Close()
		b.FinishWork()
		sentinel := errors.New("recording failed")
		for range 5 {
			err = b.Record(func(context.Context) error { now = now.Add(2 * time.Second); return sentinel })
			if !errors.Is(err, sentinel) {
				t.Fatal(err)
			}
		}
		called := false
		if err = b.Record(func(context.Context) error { called = true; return nil }); err == nil || called {
			t.Fatal("recording allowance renewed")
		}
		if _, err = b.CommandWindow(); err == nil {
			t.Fatal("recording restored network authority")
		}
	})
}

// @spec system-kensa-executor
// @ac AC-35
func TestMutationBudgetNarrow(t *testing.T) {
	t.Run("system-kensa-executor/AC-35", func(t *testing.T) {
		first, _ := NewMutationBudget(context.Background(), time.Minute)
		defer first.Close()
		next, _ := NewMutationBudget(context.Background(), time.Minute)
		defer next.Close()
		saved := first.Bounds()
		if err := next.Narrow(saved); err != nil || next.Bounds() != saved {
			t.Fatal("stored budget was not retained", err)
		}
		later := saved
		later.End = later.End.Add(time.Second)
		if err := next.Narrow(later); err == nil {
			t.Fatal("budget widened")
		}
		if _, err := next.CommandWindow(); err != nil {
			t.Fatal(err)
		}
		if err := next.Narrow(saved); err == nil {
			t.Fatal("used authority could be rebound")
		}
	})
}
