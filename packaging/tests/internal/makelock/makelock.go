// Package makelock serializes `make` runs that test helpers start in one
// checkout. Go runs test packages as separate processes, in parallel under
// `go test -p N`, and the Makefile's targets rewrite shared paths: `spa`
// removes internal/server/spa and copies the new build into it. Two packages
// running `make build` at once can delete each other's files (CP
// bugs/OW-OW-218).
//
// Every test helper that runs make in a checkout holds Lock for the whole
// command. The lock is an flock(2) on dist/.make.lock under that checkout.
// It is released when the returned function runs or the process exits, so a
// crashed test never leaves it held. A human running make takes no lock.
package makelock

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// File is the lock file's path relative to the checkout. dist/ is ignored by
// git, so the file never shows as a change.
const File = "dist/.make.lock"

// Lock blocks until it holds the make lock for the checkout at dir, and
// returns the function that releases it.
func Lock(dir string) (unlock func(), err error) {
	path := filepath.Join(dir, File)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("make lock: %w", err)
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o644)
	if err != nil {
		return nil, fmt.Errorf("make lock: %w", err)
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, fmt.Errorf("make lock %s: %w", path, err)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}
