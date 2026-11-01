package credprotect

import (
	"context"
	"testing"
	"time"
)

func TestReadBudgetBoundsImmutable(t *testing.T) {
	at := time.Date(2026, 10, 29, 12, 0, 0, 0, time.UTC)
	b, err := newReadBudget(context.Background(), time.Minute, func() time.Time { return at }, false)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	got := b.Bounds()
	if !got.Start.Equal(at) || !got.Admission.Equal(at.Add(30*time.Second)) || !got.Work.Equal(at.Add(50*time.Second)) || !got.End.Equal(at.Add(time.Minute)) {
		t.Fatalf("bounds: %+v", got)
	}
	b.FinishWork()
	if b.Bounds() != got {
		t.Fatal("finish renewed original bounds")
	}
	copy := got
	copy.End = copy.End.Add(time.Hour)
	if b.Bounds() == copy {
		t.Fatal("bounds value grants mutable authority")
	}
}
