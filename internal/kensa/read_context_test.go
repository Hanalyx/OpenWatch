package kensa

import (
	"context"
	"errors"
	"testing"
	"time"
)

// @spec system-kensa-executor
// @ac AC-30
func TestKensaIndependentCallerDeadlineIdentity(t *testing.T) {
	t.Run("system-kensa-executor/AC-30", func(t *testing.T) {
		caller, cancelCaller := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancelCaller()
		work, cancel, stop := readContext(context.Background(), caller)
		defer cancel()
		defer stop()
		select {
		case <-work.Done():
		case <-time.After(time.Second):
			t.Fatal("independent caller deadline did not end work")
		}
		if !errors.Is(work.Err(), context.DeadlineExceeded) {
			t.Fatalf("independent deadline became cancellation: %v", work.Err())
		}
		caller2, cancelCaller2 := context.WithCancel(context.Background())
		defer cancelCaller2()
		work2, cancel2, stop2 := readContext(context.Background(), caller2)
		defer cancel2()
		defer stop2()
		cancelCaller2()
		select {
		case <-work2.Done():
		case <-time.After(time.Second):
			t.Fatal("caller cancellation did not end work")
		}
		if !errors.Is(work2.Err(), context.Canceled) {
			t.Fatalf("explicit cancellation lost identity: %v", work2.Err())
		}
	})
}
