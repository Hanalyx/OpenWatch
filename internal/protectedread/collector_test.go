package protectedread_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	pr "github.com/Hanalyx/openwatch/internal/protectedread"

	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
)

// @spec system-os-intelligence
// @ac AC-23
// @ac AC-24
func TestActualCollectorProtectedPartial(t *testing.T) {
	t.Run("system-os-intelligence/AC-23", func(t *testing.T) {
		t.Run("system-os-intelligence/AC-24", func(t *testing.T) {
			var partial atomic.Bool
			f := newReadFixture(t, 127, "1001\n", "ops", func(command string) (string, int) {
				changed := partial.Load()
				switch {
				case strings.Contains(command, "sha256sum"):
					if strings.Contains(command, "/etc/shadow") && changed {
						return "", 1
					}
					hash := strings.Repeat("a", 64)
					if changed && strings.Contains(command, "/etc/passwd") {
						hash = strings.Repeat("b", 64)
					}
					path := "/etc/passwd"
					for _, candidate := range []string{"/etc/shadow", "/etc/sudoers", "/etc/ssh/sshd_config"} {
						if strings.Contains(command, candidate) {
							path = candidate
						}
					}
					return hash + "  " + path + "\n", 0
				case strings.Contains(command, "/etc/passwd"):
					shell := "/bin/bash"
					if changed {
						shell = "/bin/zsh"
					}
					return "ops:x:1001:1001:Operator:/home/ops:" + shell + "\n", 0
				case strings.Contains(command, "/etc/shadow"):
					if changed {
						return "", 1
					}
					return "ops:!:20000:0:30:7:::\n", 0
				case strings.Contains(command, "reboot-required"):
					if changed {
						return "", 127
					}
					return "", 0
				}
				return "", 127
			})
			if _, err := f.pool.Exec(context.Background(), `UPDATE credentials SET is_default=true WHERE id=$1`, f.credential); err != nil {
				t.Fatal(err)
			}
			service := collector.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service)
			if _, err := service.RunCycle(context.Background(), f.host); err != nil {
				t.Fatal("initial cycle", err)
			}
			partial.Store(true)
			events, err := service.RunCycle(context.Background(), f.host)
			if err != nil {
				t.Fatal("partial cycle", err)
			}
			var raw []byte
			var usersFresh, configFresh string
			if err = f.pool.QueryRow(context.Background(), `SELECT snapshot,category_freshness->'users'->>'status',category_freshness->'config_hashes'->>'status' FROM host_intelligence_state WHERE host_id=$1`, f.host).Scan(&raw, &usersFresh, &configFresh); err != nil {
				t.Fatal(err)
			}
			var snapshot collector.Snapshot
			if err = json.Unmarshal(raw, &snapshot); err != nil {
				t.Fatal(err)
			}
			user := snapshot.Users["ops"]
			if !user.Locked || user.MaxDays == nil || *user.MaxDays != 30 || user.Shell != "/bin/zsh" || !snapshot.RebootRequired {
				t.Fatal("actual partial cycle erased unread facts")
			}
			if snapshot.ConfigHashes["/etc/passwd"] != strings.Repeat("b", 64) || snapshot.ConfigHashes["/etc/shadow"] != strings.Repeat("a", 64) || usersFresh != "stale" || configFresh != "stale" {
				t.Fatal("actual partial cycle lost ages or hash coverage")
			}
			for _, event := range events {
				if event.Code == collector.CodeAccountUserUnlocked || event.Code == collector.CodeAccountPasswordExpired {
					t.Fatal("actual partial cycle emitted unread shadow change")
				}
			}
			if f.stdinBytes.Load() != 0 {
				t.Fatal("unprofiled sudo password reached remote")
			}
			var unresolved int
			if err = f.pool.QueryRow(context.Background(), `SELECT count(*) FROM credprotect_submissions WHERE outcome IS NULL`).Scan(&unresolved); err != nil || unresolved != 0 {
				t.Fatal("cycle left login unsettled", err)
			}
		})
	})
}

// @spec system-os-intelligence
// @ac AC-24
func TestActualCollectorChangedOriginReporting(t *testing.T) {
	t.Run("system-os-intelligence/AC-24", func(t *testing.T) {
		var afterRead func()
		f := newReadFixture(t, 127, "1001\n", "ops", func(command string) (string, int) {
			if strings.Contains(command, "/etc/passwd") && strings.Contains(command, "/usr/bin/cat") {
				afterRead()
				return "ops:x:1001:1001:Operator:/home/ops:/bin/bash\n", 0
			}
			return "", 127
		})
		if _, err := f.pool.Exec(context.Background(), `UPDATE credentials SET is_default=true WHERE id=$1`, f.credential); err != nil {
			t.Fatal(err)
		}
		afterRead = func() {
			if _, err := f.pool.Exec(context.Background(), `UPDATE hosts SET username='changed' WHERE id=$1`, f.host); err != nil {
				t.Error(err)
			}
		}
		service := collector.NewService(f.pool, nil, nil).WithProtectedReads(f.process.Observations(), f.service)
		events, err := service.RunCycle(context.Background(), f.host)
		if !errors.Is(err, credprotect.ErrAccountSnapshotChanged) || pr.Reason(err) != "account_changed" || len(events) != 0 {
			t.Fatal("discarded origin was misreported as a recording failure", err)
		}
		var facts, unresolved int
		if err = f.pool.QueryRow(context.Background(), `SELECT (SELECT count(*) FROM host_intelligence_state WHERE host_id=$1),(SELECT count(*) FROM credprotect_submissions WHERE outcome IS NULL)`, f.host).Scan(&facts, &unresolved); err != nil {
			t.Fatal(err)
		}
		if facts != 0 || unresolved != 0 {
			t.Fatal("stale origin wrote facts or interrupted settlement")
		}
	})
}
