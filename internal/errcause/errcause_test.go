package errcause

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// fixtureDSN names a closed local port, so connecting fails at once with
// pgconn's ConnectError, which carries the host, user and database.
const fixtureDSN = "postgres://fixture_cause_user:fixture-cause-password@127.0.0.1:1/fixture_cause_db?sslmode=disable&connect_timeout=2" // pragma: allowlist secret

func connectError(t *testing.T) error {
	t.Helper()
	conn, err := pgconn.Connect(context.Background(), fixtureDSN)
	if err == nil {
		_ = conn.Close(context.Background())
		t.Fatal("connected to a closed port")
	}
	var ce *pgconn.ConnectError
	if !errors.As(err, &ce) {
		t.Fatalf("want a ConnectError, got %T", err)
	}
	return err
}

// @spec system-credential-protection
// @ac AC-116
func TestCauseIsRedacted(t *testing.T) {
	t.Run("system-credential-protection/AC-116", func(t *testing.T) {
		sentinel := errors.New("fixture: fixed sentinel")
		secret := errors.New("fixture free text 192.0.2.7 token=abc") // pragma: allowlist secret
		pg := &pgconn.PgError{Code: "42P01", Message: `relation "mutation_actions" does not exist`, Detail: "fixture detail value"}
		conn := connectError(t)
		for _, c := range []struct {
			name string
			err  error
			want string
		}{
			{"nil", nil, ""},
			{"postgres", fmt.Errorf("reconcile: %w", pg), `sqlstate 42P01: relation "mutation_actions" does not exist`},
			{"connect", fmt.Errorf("reconcile: %w", conn), ConnectFailed},
			{"deadline", fmt.Errorf("reconcile: %w", context.DeadlineExceeded), "context deadline exceeded"},
			{"unknown", fmt.Errorf("reconcile: %w", secret), "*errors.errorString"},
			{"known", fmt.Errorf("reconcile: %w", sentinel), "fixture: fixed sentinel"},
			{"joined", errors.Join(pg, conn, pg), `sqlstate 42P01: relation "mutation_actions" does not exist; ` + ConnectFailed},
		} {
			got := Of(c.err, sentinel)
			if got != c.want {
				t.Errorf("%s: Of = %q, want %q", c.name, got, c.want)
			}
			for _, leak := range []string{"fixture-cause-password", "fixture_cause_user", "fixture_cause_db", "127.0.0.1", "postgres://", "fixture detail value", "192.0.2.7", "token=abc"} { // pragma: allowlist secret
				if strings.Contains(got, leak) {
					t.Errorf("%s: cause %q carries %q", c.name, got, leak)
				}
			}
		}
		if raw := conn.Error(); !strings.Contains(raw, "fixture_cause_user") {
			t.Fatalf("control: the raw ConnectError no longer names its user (%q), so this test no longer shows the redaction", raw)
		}
	})
}

// @spec system-credential-protection
// @ac AC-116
func TestLimiterAdmitsACauseOncePerInterval(t *testing.T) {
	t.Run("system-credential-protection/AC-116", func(t *testing.T) {
		now := time.Unix(1_000_000, 0)
		l := NewLimiterAt(time.Minute, func() time.Time { return now })
		step := func(key string, wantOK bool, wantSuppressed int) {
			t.Helper()
			ok, n := l.Allow(key)
			if ok != wantOK || n != wantSuppressed {
				t.Fatalf("Allow(%q) at %s = %v,%d; want %v,%d", key, now.Format(time.TimeOnly), ok, n, wantOK, wantSuppressed)
			}
		}
		step("a", true, 0)
		step("b", true, 0)
		now = now.Add(200 * time.Millisecond)
		step("a", false, 0)
		step("a", false, 0)
		now = now.Add(time.Minute)
		step("a", true, 2)
		step("a", false, 0)
		step("b", true, 0)
		// A full table never silences a new cause.
		for i := 0; i < maxKeys+10; i++ {
			step(fmt.Sprintf("k%d", i), true, 0)
		}
		if len(l.keys) > maxKeys {
			t.Fatalf("limiter holds %d keys, want at most %d", len(l.keys), maxKeys)
		}
	})
}
