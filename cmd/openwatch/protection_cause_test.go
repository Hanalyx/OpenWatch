package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/errcause"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/jackc/pgx/v5/pgconn"
)

// @spec system-credential-protection
// @ac AC-116
// Credential protection startup names its cause in serve and the worker:
// the composition failure that exits, and the partial start that refuses
// protected work. A connection failure never carries its DSN.
func TestProtectionStartupLogsRedactedCause(t *testing.T) {
	t.Run("system-credential-protection/AC-116", func(t *testing.T) {
		dsn := "postgres://fixture_startup_user:fixture-startup-password@127.0.0.1:1/fixture_startup_db?sslmode=disable&connect_timeout=2" // pragma: allowlist secret
		_, connErr := pgconn.Connect(context.Background(), dsn)
		if connErr == nil || !strings.Contains(connErr.Error(), "fixture_startup_user") {
			t.Fatalf("control: want a ConnectError naming its user, got %v", connErr)
		}
		pg := &pgconn.PgError{Code: "42P01", Message: `relation "credprotect_owners" does not exist`}
		for _, c := range []struct {
			name     string
			composed bool
			err      error
			msg      string
			cause    string
		}{
			{"key not loaded", false, secretkey.ErrKeyNotLoaded, "credential protection composition unavailable", secretkey.ErrKeyNotLoaded.Error()},
			{"connection", false, fmt.Errorf("start: %w", connErr), "credential protection composition unavailable", errcause.ConnectFailed},
			{"schema", true, errors2(credprotect.ErrProcessUnavailable, pg), "credential protection startup unavailable; protected work refused",
				credprotect.ErrProcessUnavailable.Error() + `; sqlstate 42P01: relation "credprotect_owners" does not exist`},
		} {
			var buf bytes.Buffer
			previous := slog.Default()
			slog.SetDefault(slog.New(slog.NewJSONHandler(&buf, nil)))
			logProtectionStartup(context.Background(), c.composed, c.err)
			slog.SetDefault(previous)
			var rec map[string]any
			if e := json.Unmarshal(buf.Bytes(), &rec); e != nil {
				t.Fatalf("%s: %v %s", c.name, e, buf.String())
			}
			if rec["level"] != "ERROR" || rec["msg"] != c.msg || rec["cause"] != c.cause {
				t.Errorf("%s: %v, want ERROR %q with cause %q", c.name, rec, c.msg, c.cause)
			}
			for _, leak := range []string{"fixture-startup-password", "fixture_startup_user", "fixture_startup_db", "127.0.0.1", "postgres://"} { // pragma: allowlist secret
				if strings.Contains(buf.String(), leak) {
					t.Errorf("%s: log carries %q", c.name, leak)
				}
			}
		}
		for _, path := range []string{"main.go", "worker.go"} {
			raw, e := os.ReadFile(path)
			if e != nil {
				t.Fatal(e)
			}
			src := string(raw)
			if strings.Count(src, "logProtectionStartup(ctx, false, protectionErr)") != 1 || strings.Count(src, "logProtectionStartup(ctx, true, protectionErr)") != 1 {
				t.Errorf("%s: credential protection startup is not logged through logProtectionStartup with its error", path)
			}
			if strings.Contains(src, `"credential protection startup unavailable; protected work refused")`) || strings.Contains(src, `"credential protection composition unavailable")`) {
				t.Errorf("%s: logs credential protection startup without its cause", path)
			}
		}
	})
}

func errors2(a, b error) error { return fmt.Errorf("%w: %w", a, b) }
