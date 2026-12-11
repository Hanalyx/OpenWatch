//go:build linux

// @spec release-upgrade
//
// AC traceability (this file):
//
//	AC-14  TestCheck_StopsCopyingWhenCanceled

package kensastore

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// @ac AC-14
// AC-14: a check whose context is canceled stops copying, returns the
// context's error and removes its scratch copy. The store's -wal is a FIFO
// whose writer sends one byte every 10 ms for 5 s, standing in for a large
// file that takes long to copy; the context is canceled 200 ms in. A copy
// that ignored the context would read until the writer stops. An already
// canceled context starts no copy at all.
func TestCheck_StopsCopyingWhenCanceled(t *testing.T) {
	t.Run("release-upgrade/AC-14", func(t *testing.T) {
		reached := 0
		saved := interruptedLegacy
		interruptedLegacy = func(context.Context, string, int) ([]Interrupted, bool, error) {
			reached++
			return nil, true, nil
		}
		t.Cleanup(func() { interruptedLegacy = saved })

		dir := t.TempDir()
		path := filepath.Join(dir, "remediation.db")
		if err := os.WriteFile(path, []byte("store"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Mkfifo(path+"-wal", 0o600); err != nil {
			t.Fatal(err)
		}
		stop := make(chan struct{})
		writerDone := make(chan struct{})
		go func() {
			defer close(writerDone)
			w, err := os.OpenFile(path+"-wal", os.O_WRONLY, 0)
			if err != nil {
				return
			}
			defer func() { _ = w.Close() }()
			deadline := time.After(5 * time.Second)
			for {
				select {
				case <-stop:
					return
				case <-deadline:
					return
				case <-time.After(10 * time.Millisecond):
					if _, err := w.Write([]byte{0}); err != nil {
						return
					}
				}
			}
		}()
		t.Cleanup(func() { close(stop); <-writerDone })

		work := t.TempDir()
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(200*time.Millisecond, cancel)
		start := time.Now()
		_, err := Check(ctx, path, work, RefusingSchema)
		took := time.Since(start)
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Check after cancel returned %v after %v, want context.Canceled", err, took)
		}
		if took > 2*time.Second {
			t.Fatalf("Check took %v to stop after its context was canceled at 200ms", took)
		}
		if reached != 0 {
			t.Fatal("Check ran the store query after its context was canceled")
		}
		if left, _ := os.ReadDir(work); len(left) != 0 {
			t.Fatalf("the scratch copy was left behind: %d entries in the work dir", len(left))
		}

		canceled, cancelNow := context.WithCancel(context.Background())
		cancelNow()
		store := filepath.Join(t.TempDir(), "remediation.db")
		if err := os.WriteFile(store, []byte("store"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := Check(canceled, store, work, RefusingSchema); !errors.Is(err, context.Canceled) {
			t.Fatalf("Check with a canceled context returned %v, want context.Canceled", err)
		}
		if reached != 0 {
			t.Fatal("Check with a canceled context ran the store query")
		}
		if left, _ := os.ReadDir(work); len(left) != 0 {
			t.Fatalf("the scratch copy was left behind: %d entries in the work dir", len(left))
		}
	})
}
