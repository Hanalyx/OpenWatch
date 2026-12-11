// @spec api-health
//
// AC traceability (this file):
//
//	AC-07  TestKensaStoreBootCheck

package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	pkgkensa "github.com/Hanalyx/kensa/pkg/kensa"
	"github.com/Hanalyx/openwatch/internal/kensastore"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
)

// storeCheckNoHost satisfies Kensa's TransportFactory; creating a fixture
// store never connects to a host.
type storeCheckNoHost struct{}

func (storeCheckNoHost) Connect(context.Context, kensaapi.HostConfig) (kensaapi.Transport, error) {
	return nil, os.ErrInvalid
}

// lockedLog is a slog sink the background check may write while the test
// reads it.
type lockedLog struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (l *lockedLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.Write(p)
}

func (l *lockedLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.buf.String()
}

// bootCheckRun is one fixture boot check and what it did.
type bootCheckRun struct {
	check    *kensaStoreBootCheck
	checks   atomic.Int32
	degraded []string
	mu       sync.Mutex
	log      *lockedLog
}

func (r *bootCheckRun) codes() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.degraded...)
}

// newBootCheck builds the check serve runs, over store, with the real
// kensastore.Check (counted), ample free space and a 10 ms retry, and
// captures the default logger for the test.
func newBootCheck(t *testing.T, store string) *bootCheckRun {
	t.Helper()
	r := &bootCheckRun{log: &lockedLog{}}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(r.log, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	r.check = &kensaStoreBootCheck{
		store:      store,
		freeSpace:  func(string) (uint64, error) { return 1 << 40, nil },
		retryAfter: 10 * time.Millisecond,
		now:        time.Now,
		check: func(ctx context.Context, db, work string, target int) (kensastore.Result, error) {
			r.checks.Add(1)
			return kensastore.Check(ctx, db, work, target)
		},
		degrade: func(code string) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.degraded = append(r.degraded, code)
		},
	}
	return r
}

func scratchDirs(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), kensastore.ScratchPrefix) {
			out = append(out, e.Name())
		}
	}
	return out
}

// @ac AC-07
// AC-07, serve's boot store check: once per boot, in the background,
// kensastore.Check reads a scratch copy of Kensa's remediation store in the
// store's own directory. Only a store that fails the check twice, 5 s apart
// in serve, records kensa_store_unavailable; a store holding transactions the
// linked Kensa's migration would refuse fails it, and the log names them; one failure followed by a pass
// (a copy torn by a concurrent write) records nothing. An absent store is
// healthy and nothing is created. When the directory lacks the space for a
// scratch copy (twice the store's files plus 64 MiB) the check is skipped
// with one WARN that carries sizes only, and nothing is recorded. The
// scratch copy is removed after a pass and after a failure; a scratch
// directory older than an hour, left by a check that was killed, is swept at
// boot, and a fresh one is kept. A boot canceled while it waits to retry
// records nothing.
func TestKensaStoreBootCheck(t *testing.T) {
	t.Run("api-health/AC-07", func(t *testing.T) {
		t.Run("corrupt_store_degrades", func(t *testing.T) {
			dir := t.TempDir()
			store := filepath.Join(dir, "remediation.db")
			junk := bytes.Repeat([]byte("not a sqlite store "), 64)
			if err := os.WriteFile(store, junk, 0o600); err != nil {
				t.Fatal(err)
			}
			r := newBootCheck(t, store)
			r.check.run(context.Background())
			if got := r.codes(); len(got) != 1 || got[0] != mutationresult.RefusalKensaStoreUnavailable {
				t.Fatalf("recorded %v, want [kensa_store_unavailable]", got)
			}
			if n := r.checks.Load(); n != 2 {
				t.Errorf("checked %d times, want 2 (one retry)", n)
			}
			if !strings.Contains(r.log.String(), `"code":"kensa_store_unavailable"`) {
				t.Errorf("the boot log does not record kensa_store_unavailable:\n%s", r.log)
			}
			if after, err := os.ReadFile(store); err != nil || !bytes.Equal(after, junk) {
				t.Errorf("the store changed or went away (err %v)", err)
			}
			if left := scratchDirs(t, dir); len(left) != 0 {
				t.Errorf("scratch left after a failed check: %v", left)
			}
		})

		t.Run("absent_store_healthy_no_file", func(t *testing.T) {
			dir := t.TempDir()
			r := newBootCheck(t, filepath.Join(dir, "remediation.db"))
			r.check.run(context.Background())
			if got := r.codes(); len(got) != 0 {
				t.Fatalf("recorded %v for an absent store, want nothing", got)
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Errorf("the check created %d entries beside an absent store", len(entries))
			}
		})

		t.Run("store_that_opens_healthy_scratch_removed", func(t *testing.T) {
			dir := t.TempDir()
			store := filepath.Join(dir, "remediation.db")
			svc, err := pkgkensa.DefaultWithTransportFactory(context.Background(), store, storeCheckNoHost{})
			if err != nil {
				t.Fatal(err)
			}
			if err := svc.Close(); err != nil {
				t.Fatal(err)
			}
			r := newBootCheck(t, store)
			r.check.run(context.Background())
			if got := r.codes(); len(got) != 0 {
				t.Fatalf("recorded %v for a store that opens, want nothing", got)
			}
			if n := r.checks.Load(); n != 1 {
				t.Errorf("checked %d times, want 1", n)
			}
			if left := scratchDirs(t, dir); len(left) != 0 {
				t.Errorf("scratch left after a passed check: %v", left)
			}
		})

		t.Run("space_guard_skips", func(t *testing.T) {
			dir := t.TempDir()
			store := filepath.Join(dir, "remediation.db")
			if err := os.WriteFile(store, make([]byte, 4096), 0o600); err != nil {
				t.Fatal(err)
			}
			r := newBootCheck(t, store)
			r.check.freeSpace = func(string) (uint64, error) { return 64 << 20, nil }
			r.check.run(context.Background())
			if n := r.checks.Load(); n != 0 {
				t.Errorf("checked %d times with too little free space, want 0", n)
			}
			if got := r.codes(); len(got) != 0 {
				t.Errorf("recorded %v for a skipped check, want nothing", got)
			}
			log := r.log.String()
			if n := strings.Count(log, `"level":"WARN"`); n != 1 {
				t.Errorf("%d WARN lines, want 1:\n%s", n, log)
			}
			for _, want := range []string{`"store_bytes":4096`, `"free_bytes":67108864`, `"need_bytes":67117056`} {
				if !strings.Contains(log, want) {
					t.Errorf("the skip WARN lacks %s:\n%s", want, log)
				}
			}
			if strings.Contains(log, dir) {
				t.Errorf("the skip WARN names the store's path:\n%s", log)
			}
		})

		t.Run("fail_then_pass_not_degraded", func(t *testing.T) {
			dir := t.TempDir()
			store := filepath.Join(dir, "remediation.db")
			if err := os.WriteFile(store, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			r := newBootCheck(t, store)
			r.check.check = func(context.Context, string, string, int) (kensastore.Result, error) {
				if r.checks.Add(1) == 1 {
					return kensastore.Result{}, errors.New("kensastore: read schema version: database disk image is malformed")
				}
				return kensastore.Result{Present: true}, nil
			}
			r.check.run(context.Background())
			if got := r.codes(); len(got) != 0 {
				t.Errorf("recorded %v after a failure and a pass, want nothing", got)
			}
			if n := r.checks.Load(); n != 2 {
				t.Errorf("checked %d times, want 2", n)
			}
		})

		t.Run("interrupted_transactions_degrade", func(t *testing.T) {
			dir := t.TempDir()
			store := filepath.Join(dir, "remediation.db")
			if err := os.WriteFile(store, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			r := newBootCheck(t, store)
			r.check.check = func(context.Context, string, string, int) (kensastore.Result, error) {
				r.checks.Add(1)
				return kensastore.Result{Present: true, Checked: true, Interrupted: []kensastore.Interrupted{{TxnID: "0193a5c2-0000-7000-8000-000000000359", HostID: "10.0.0.7"}}}, nil
			}
			r.check.run(context.Background())
			if got := r.codes(); len(got) != 1 || got[0] != mutationresult.RefusalKensaStoreUnavailable {
				t.Fatalf("recorded %v for a store the linked Kensa refuses, want [kensa_store_unavailable]", got)
			}
			if log := r.log.String(); !strings.Contains(log, "0193a5c2-0000-7000-8000-000000000359 on 10.0.0.7") {
				t.Errorf("the boot log does not name the interrupted transaction:\n%s", log)
			}
		})

		t.Run("canceled_while_waiting_to_retry", func(t *testing.T) {
			dir := t.TempDir()
			store := filepath.Join(dir, "remediation.db")
			if err := os.WriteFile(store, []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
			r := newBootCheck(t, store)
			r.check.retryAfter = time.Hour
			ctx, cancel := context.WithCancel(context.Background())
			r.check.check = func(context.Context, string, string, int) (kensastore.Result, error) {
				r.checks.Add(1)
				cancel()
				return kensastore.Result{}, errors.New("kensastore: read schema version: file is not a database")
			}
			done := make(chan struct{})
			go func() { r.check.run(ctx); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("the check did not stop when serve's context was canceled")
			}
			if got := r.codes(); len(got) != 0 {
				t.Errorf("recorded %v on a canceled boot, want nothing", got)
			}
		})

		t.Run("sweep_removes_only_stale_scratch", func(t *testing.T) {
			dir := t.TempDir()
			old := time.Now().Add(-2 * time.Hour)
			mk := func(name string, dirent bool, mtime time.Time) {
				p := filepath.Join(dir, name)
				if dirent {
					if err := os.MkdirAll(filepath.Join(p, "inner"), 0o700); err != nil {
						t.Fatal(err)
					}
				} else if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chtimes(p, mtime, mtime); err != nil {
					t.Fatal(err)
				}
			}
			mk(kensastore.ScratchPrefix+"stale", true, old)
			mk(kensastore.ScratchPrefix+"fresh", true, time.Now())
			mk(kensastore.ScratchPrefix+"file", false, old)
			mk("other-old", true, old)
			r := newBootCheck(t, filepath.Join(dir, "remediation.db"))
			r.check.run(context.Background())
			for name, want := range map[string]bool{
				kensastore.ScratchPrefix + "stale": false,
				kensastore.ScratchPrefix + "fresh": true,
				kensastore.ScratchPrefix + "file":  true,
				"other-old":                        true,
			} {
				_, err := os.Lstat(filepath.Join(dir, name))
				if got := err == nil; got != want {
					t.Errorf("%s present = %v after the sweep, want %v", name, got, want)
				}
			}
		})

		t.Run("free_bytes_reads_the_filesystem", func(t *testing.T) {
			if free, err := freeBytes(t.TempDir()); err != nil || free == 0 {
				t.Fatalf("freeBytes = %d, %v; want the directory's free space", free, err)
			}
			if _, err := freeBytes(filepath.Join(t.TempDir(), "absent")); err == nil {
				t.Fatal("freeBytes of an absent directory returned no error")
			}
		})

		t.Run("no_durable_store_path", func(t *testing.T) {
			r := newBootCheck(t, "")
			r.check.run(context.Background())
			if n, got := r.checks.Load(), r.codes(); n != 0 || len(got) != 0 {
				t.Errorf("checked %d times and recorded %v with no store path, want neither", n, got)
			}
		})
	})
}
