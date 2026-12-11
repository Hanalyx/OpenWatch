// Package errcause reduces an error to a cause that is safe to write to a
// log line, and limits how often a repeated cause is written.
//
// A cause names what failed, never the connection string, a credential, or
// free text an unknown error might carry:
//
//   - a PostgreSQL error is its SQLSTATE and server message;
//   - a failed database connection is a fixed text, because pgconn's
//     ConnectError names the host, user and database it tried;
//   - context cancellation and deadline are their fixed texts;
//   - an error the caller names as known contributes its own fixed text;
//   - anything else contributes only its Go type.
package errcause

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// ConnectFailed is the cause written for a failed database connection.
const ConnectFailed = "database connection failed"

// Of returns the redacted cause of err, or "" for a nil error. known lists
// sentinel errors whose text is fixed and safe to log; each one err matches
// contributes its text. Distinct parts are joined with "; " in the order
// found.
func Of(err error, known ...error) string {
	if err == nil {
		return ""
	}
	var parts []string
	seen := map[string]bool{}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			parts = append(parts, s)
		}
	}
	for _, k := range known {
		if k != nil && errors.Is(err, k) {
			add(k.Error())
		}
	}
	var visit func(error)
	visit = func(e error) {
		if e == nil {
			return
		}
		for _, k := range known {
			if k != nil && e == k {
				return
			}
		}
		switch v := e.(type) {
		case *pgconn.PgError:
			add("sqlstate " + v.Code + ": " + v.Message)
			return
		case *pgconn.ConnectError:
			add(ConnectFailed)
			return
		}
		if e == context.Canceled || e == context.DeadlineExceeded {
			add(e.Error())
			return
		}
		switch u := e.(type) {
		case interface{ Unwrap() []error }:
			for _, inner := range u.Unwrap() {
				visit(inner)
			}
			return
		case interface{ Unwrap() error }:
			if inner := u.Unwrap(); inner != nil {
				visit(inner)
				return
			}
		}
		add(fmt.Sprintf("%T", e))
	}
	visit(err)
	return strings.Join(parts, "; ")
}

// Limiter admits each distinct key at most once per interval. It is safe for
// concurrent use. It holds at most maxKeys keys; a new key past that evicts
// the one admitted longest ago, so a new cause is never silenced.
type Limiter struct {
	mu    sync.Mutex
	every time.Duration
	now   func() time.Time
	keys  map[string]*limited
}

type limited struct {
	last       time.Time
	suppressed int
}

const maxKeys = 256

// NewLimiter returns a Limiter that admits a key once per every.
func NewLimiter(every time.Duration) *Limiter {
	return NewLimiterAt(every, time.Now)
}

// NewLimiterAt is NewLimiter reading the time from now.
func NewLimiterAt(every time.Duration, now func() time.Time) *Limiter {
	return &Limiter{every: every, now: now, keys: map[string]*limited{}}
}

// Allow reports whether key may be logged now and, when it may, how many
// times it was refused since it was last admitted.
func (l *Limiter) Allow(key string) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	k := l.keys[key]
	if k == nil {
		if len(l.keys) >= maxKeys {
			var oldest string
			var at time.Time
			for name, v := range l.keys {
				if oldest == "" || v.last.Before(at) {
					oldest, at = name, v.last
				}
			}
			delete(l.keys, oldest)
		}
		l.keys[key] = &limited{last: now}
		return true, 0
	}
	if now.Sub(k.last) < l.every {
		k.suppressed++
		return false, 0
	}
	suppressed := k.suppressed
	k.last, k.suppressed = now, 0
	return true, suppressed
}
