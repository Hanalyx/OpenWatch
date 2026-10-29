package sshprivilege

import (
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	gossh "github.com/gliderlabs/ssh"
)

// @spec system-ssh-connectivity
// @ac AC-18
// @ac AC-19
// @ac AC-21
func TestPrivilegeProbeCachedOnlyRegardlessOfPolicyAndHint(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-18", func(t *testing.T) {
		t.Run("system-ssh-connectivity/AC-19", func(t *testing.T) {
			t.Run("system-ssh-connectivity/AC-21", func(t *testing.T) {
				for _, code := range []int{0, 1} {
					for _, allow := range []bool{false, true} {
						t.Run(strings.Join([]string{string(rune('0' + code)), map[bool]string{false: "off", true: "on"}[allow]}, "-"), func(t *testing.T) {
							f := readfixture.New(t, func(s gossh.Session) { _ = s.Exit(code) })
							f.Policy.Allow = allow
							ctx := context.Background()
							if err := connprofile.NewStore(f.Pool).RecordSudoMode(ctx, f.Host, connprofile.SudoPassword); err != nil {
								t.Fatal(err)
							}
							origin, err := f.Process.Observations().CaptureObservation(ctx, credprotect.ObservationSelection{HostID: f.Host, Consumer: credprotect.ObservationScheduled})
							if err != nil {
								t.Fatal(err)
							}
							budget, err := credprotect.NewReadBudget(ctx, time.Minute)
							if err != nil {
								t.Fatal(err)
							}
							defer budget.Close()
							result := ProtectedProbe(f.Reads)(ctx, origin, budget, 3*time.Second)
							if code == 0 {
								if result.Err != nil || !result.OK || result.Evaluation != credprotect.ObservationEvaluated {
									t.Fatal(result)
								}
							} else if result.Evaluation != credprotect.ObservationNotEvaluated || result.OK || result.Reason == "" {
								t.Fatal("denial presented as observation", result)
							}
							if f.Policy.Calls.Load() != 0 || f.Execs.Load() != 1 || f.StdinBytes.Load() != 0 || f.Authentications.Load() != 1 {
								t.Fatal("probe performed verification, replay or password sudo")
							}
							command := <-f.Commands
							if strings.Contains(command, "-S") || !strings.Contains(command, "-n") || !strings.Contains(command, "/usr/bin/true") {
								t.Fatal("wrong command", command)
							}
							if code == 0 && (result.Hints.SSHAuthMethod != connprofile.AuthPassword || result.Hints.SudoMode != connprofile.SudoNopasswd) {
								t.Fatal("successful hints lost", result.Hints)
							}
							// The probe returns hints; it does not write them before the coordinator saves.
							hint, err := connprofile.NewStore(f.Pool).Get(ctx, f.Host)
							if err != nil || hint.SudoMode != connprofile.SudoPassword {
								t.Fatal("probe saved hints outside origin transaction", err)
							}
						})
					}
				}
			})
		})
	})
}

// @spec system-connection-profile
// @ac AC-09
// @ac AC-12
func TestPrivilegeProbeReturnsHintsForAtomicSave(t *testing.T) {
	t.Run("system-connection-profile/AC-09", func(t *testing.T) {
		t.Run("system-connection-profile/AC-12", func(t *testing.T) {
			f := readfixture.New(t, func(s gossh.Session) { _, _ = io.WriteString(s, ""); _ = s.Exit(0) })
			ctx := context.Background()
			origin, err := f.Process.Observations().CaptureObservation(ctx, credprotect.ObservationSelection{HostID: f.Host, Consumer: credprotect.ObservationScheduled})
			if err != nil {
				t.Fatal(err)
			}
			budget, err := credprotect.NewReadBudget(ctx, time.Minute)
			if err != nil {
				t.Fatal(err)
			}
			defer budget.Close()
			got := ProtectedProbe(f.Reads)(ctx, origin, budget, time.Second)
			if got.Err != nil || got.Hints.SSHAuthMethod != connprofile.AuthPassword || got.Hints.SudoMode != connprofile.SudoNopasswd {
				t.Fatal(got)
			}
			var count int
			if err = f.Pool.QueryRow(ctx, `SELECT count(*) FROM host_connection_profile WHERE host_id=$1`, f.Host).Scan(&count); err != nil || count != 0 {
				t.Fatal("probe wrote uncoordinated hint", count, err)
			}
		})
	})
}
