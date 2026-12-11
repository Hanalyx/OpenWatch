package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/Hanalyx/openwatch/internal/kensastore"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
)

const (
	// storeCheckRetryAfter separates the two checks. A copy taken while
	// Kensa wrote the store can be torn, so one failure is not enough.
	storeCheckRetryAfter = 5 * time.Second
	// storeCheckHeadroom is the free space the check leaves beside the store,
	// beyond the scratch copy itself.
	storeCheckHeadroom = 64 << 20
	// storeCheckStaleAfter is how old a scratch directory must be before the
	// boot sweep removes it; a check takes seconds, not an hour.
	storeCheckStaleAfter = time.Hour
)

// kensaStoreBootCheck tells serve's health probe whether Kensa's remediation
// store opens, without opening it (spec api-health AC-07). The protected path
// composes its engine per operation, so nothing at boot would otherwise find
// a store that will not open until the first apply is refused.
//
// It runs once per boot, in the background, so a large store never delays
// readiness: health reads healthy until it finishes. It checks a scratch copy
// in the store's own directory with kensastore.Check, and records
// kensa_store_unavailable only when two checks storeCheckRetryAfter apart
// both fail. An engine that would not start for another reason is not
// detected at boot; that needs a composition, which the protected path makes
// only per operation.
type kensaStoreBootCheck struct {
	// store is the absolute store path, or "" when no durable store is
	// configured (kensaStorePath).
	store      string
	freeSpace  func(dir string) (uint64, error)
	check      func(ctx context.Context, dbPath, workDir string, targetSchema int) (kensastore.Result, error)
	retryAfter time.Duration
	now        func() time.Time
	// degrade records the code for the health probe.
	degrade func(code string)
}

func (c *kensaStoreBootCheck) run(ctx context.Context) {
	if c.store == "" {
		return
	}
	dir := filepath.Dir(c.store)
	c.sweep(ctx, dir)
	for attempt := 1; ; attempt++ {
		size, present := storeFilesSize(c.store)
		if !present {
			slog.InfoContext(ctx, "kensa store check: no store yet; Kensa creates it on first use")
			return
		}
		need := 2*size + storeCheckHeadroom
		free, err := c.freeSpace(dir)
		if err != nil {
			slog.WarnContext(ctx, "kensa store check skipped: the free space beside the store could not be read",
				slog.String("error", err.Error()))
			return
		}
		if free < need {
			slog.WarnContext(ctx, "kensa store check skipped: not enough free space beside the store for a scratch copy",
				slog.Uint64("store_bytes", size), slog.Uint64("free_bytes", free), slog.Uint64("need_bytes", need))
			return
		}
		res, err := c.check(ctx, c.store, dir, kensastore.LinkedSchema)
		if err == nil && len(res.Interrupted) != 0 {
			// The linked Kensa's migration would refuse this store (KN-359).
			err = interruptedError(res.Interrupted)
		}
		if err == nil {
			slog.InfoContext(ctx, "kensa store check passed", slog.Int("attempt", attempt))
			return
		}
		if ctx.Err() != nil {
			return
		}
		if attempt == 2 {
			slog.ErrorContext(ctx, "kensa store check failed twice: apply and rollback will be refused; health reports degraded",
				slog.String("code", mutationresult.RefusalKensaStoreUnavailable),
				slog.String("detail", err.Error()))
			c.degrade(mutationresult.RefusalKensaStoreUnavailable)
			return
		}
		slog.WarnContext(ctx, "kensa store check failed; checking once more",
			slog.String("detail", err.Error()), slog.Duration("retry_after", c.retryAfter))
		t := time.NewTimer(c.retryAfter)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// sweep removes scratch directories a killed check left in dir, once they are
// older than storeCheckStaleAfter. It removes nothing else.
func (c *kensaStoreBootCheck) sweep(ctx context.Context, dir string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, e := range entries {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), kensastore.ScratchPrefix) {
			continue
		}
		info, err := e.Info()
		if err != nil || c.now().Sub(info.ModTime()) < storeCheckStaleAfter {
			continue
		}
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			slog.WarnContext(ctx, "kensa store check: a stale scratch directory could not be removed",
				slog.String("name", e.Name()), slog.String("error", err.Error()))
			continue
		}
		slog.InfoContext(ctx, "kensa store check: removed a stale scratch directory", slog.String("name", e.Name()))
	}
}

// interruptedError names the transactions an earlier release left
// interrupted, which the linked Kensa refuses to migrate.
func interruptedError(found []kensastore.Interrupted) error {
	names := make([]string, 0, len(found))
	for _, f := range found {
		names = append(names, f.TxnID+" on "+f.HostID)
	}
	return fmt.Errorf("the linked Kensa refuses this store: interrupted transactions %s", strings.Join(names, ", "))
}

// storeFilesSize sums the store's database, -wal and -shm files. present is
// false only when the database file does not exist; a store that cannot be
// read is present, so the check reports it.
func storeFilesSize(store string) (size uint64, present bool) {
	for _, suffix := range []string{"", "-wal", "-shm"} {
		info, err := os.Stat(store + suffix)
		if err != nil {
			if suffix == "" && errors.Is(err, os.ErrNotExist) {
				return 0, false
			}
			continue
		}
		if n := info.Size(); n > 0 {
			size += uint64(n)
		}
	}
	return size, true
}

// freeBytes is the space an unprivileged process may use in dir.
func freeBytes(dir string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return 0, err
	}
	if st.Bsize <= 0 {
		return 0, fmt.Errorf("statfs %s: block size %d", filepath.Base(dir), st.Bsize)
	}
	return st.Bavail * uint64(st.Bsize), nil
}
