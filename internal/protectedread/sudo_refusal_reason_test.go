package protectedread_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	pr "github.com/Hanalyx/openwatch/internal/protectedread"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// @spec system-sudo-refusal-reason
// @ac AC-06
// The liveness probe, the collector and discovery read privileged facts in
// cached mode. A sudo refusal there gives each field the fixed reason that
// the collector, discovery and liveness store and the UI shows.
func TestReadNamesCachedSudoRefusal(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-06", func(t *testing.T) {
		for _, c := range []struct {
			name     string
			consumer pr.Consumer
			origin   credprotect.ObservationConsumer
			command  pr.CommandID
		}{
			{"liveness", pr.Liveness, credprotect.ObservationScheduled, pr.PrivilegeTrue},
			{"collector", pr.Collector, credprotect.ObservationCollector, pr.Shadow},
			{"discovery", pr.Discovery, credprotect.ObservationDiscovery, pr.NFTRules},
		} {
			// Direct form has no marker: without the text, exit 1 may be the
			// command's own, except /usr/bin/true's, which cannot exit 1.
			withoutText := "execution_not_established"
			if c.command == pr.PrivilegeTrue {
				withoutText = "sudo_refused"
			}
			for _, reply := range []struct{ stderr, want string }{
				{"sudo: a password is required\n", "sudo_password_required"},
				{"nft: permission denied\n", withoutText},
			} {
				t.Run(c.name+"/"+reply.want, func(t *testing.T) {
					f := newReadFixture(t, 1, "1001\n", "ops", func(cmd string) (string, int) {
						if strings.Contains(cmd, "sudo") {
							return "stderr:" + reply.stderr, 1
						}
						return "", 0
					})
					origin, err := f.process.Observations().CaptureObservation(context.Background(), credprotect.ObservationSelection{HostID: f.host, CredentialID: f.credential, Consumer: c.origin})
					if err != nil {
						t.Fatal(err)
					}
					budget, err := credprotect.NewReadBudget(context.Background(), time.Minute)
					if err != nil {
						t.Fatal(err)
					}
					defer budget.Close()
					op, _, err := f.service.Begin(context.Background(), pr.Request{Origin: origin, Consumer: c.consumer, NetworkTimeout: 3 * time.Second, Budget: budget})
					if err != nil {
						t.Fatal(err)
					}
					defer op.Close()
					observed, err := op.Read(context.Background(), c.command)
					if observed.Evaluation != credprotect.ObservationNotEvaluated || observed.Reason != reply.want || pr.Reason(err) != reply.want || !errors.Is(err, owssh.ErrExecutionNotEstablished) {
						t.Fatalf("reason=%q err=%v want %q", observed.Reason, err, reply.want)
					}
					if f.stdinBytes.Load() != 0 {
						t.Fatal("a password reached sudo")
					}
					if strings.Contains(err.Error(), "password is required") || strings.Contains(err.Error(), "permission denied") {
						t.Fatal("host stderr reached the error text", err)
					}
				})
			}
		}
	})
}

// @spec system-sudo-refusal-reason
// @ac AC-02
func TestReasonNamesSudoSentinels(t *testing.T) {
	t.Run("system-sudo-refusal-reason/AC-02", func(t *testing.T) {
		for _, tc := range []struct {
			err  error
			want string
		}{
			{errors.Join(owssh.ErrExecutionNotEstablished, owssh.ErrSudoPasswordRequired), "sudo_password_required"},
			{errors.Join(owssh.ErrExecutionNotEstablished, owssh.ErrSudoRefused), "sudo_refused"},
			{owssh.ErrExecutionNotEstablished, "execution_not_established"},
			{credprotect.NewAttemptFailure(credprotect.FailureSudoRefused, owssh.ErrSudoRefused, nil), "sudo_refused"},
		} {
			if got := pr.Reason(tc.err); got != tc.want {
				t.Errorf("%v: got %s want %s", tc.err, got, tc.want)
			}
		}
	})
}
