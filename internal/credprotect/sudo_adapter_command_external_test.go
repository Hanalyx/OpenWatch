//go:build openwatch_adapter_fixture

package credprotect_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/google/uuid"
	cryptossh "golang.org/x/crypto/ssh"
)

func adapterCommand(t *testing.T, a *adapterBoundary, activate bool) (owssh.SudoInvocation, adapterRun) {
	t.Helper()
	ctx := adapterCtx(t)
	session, selection, err := owssh.NewAdapterFixtureSession(t, ctx, a.client, a.f.Account, owssh.SudoSessionDependencies{Protection: a.protection, Owner: a.f.Owner, Profiles: a.profiles})
	if err != nil {
		t.Fatal(err)
	}
	a.session = session
	invocation, err := session.ResolveCommand(ctx, selection, owssh.CommandPassword, adapterLimits())
	if err != nil {
		t.Fatal(err)
	}
	a.verification, err = session.ResolveVerification(ctx, adapterLimits())
	if err != nil {
		t.Fatal(err)
	}
	a.descriptor, err = owssh.DescribeSudoInvocation(invocation)
	if err != nil {
		t.Fatal(err)
	}
	if activate {
		// Bootstrap account state in the fixture. The command itself retains its
		// real ordinary sudo reservation and both authoritative sudo fences.
		sub, err := a.f.Store.Reserve(ctx, cp.Request{Authentication: a.f.Authentication, Kind: cp.KindVerification, Stage: "adapter-bootstrap", Owner: a.f.Owner, TTL: time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := a.f.Store.Settle(ctx, sub.ID, cp.OutcomeVerified); err != nil {
			t.Fatal(err)
		}
	}
	run := func(ctx context.Context) (adapterResult, error) {
		r, err := session.Run(ctx, invocation, a.f.Authentication)
		return adapterResult{r.Attempt, r.PasswordSent, r.Complete, r.ExitStatus, r.Execution}, err
	}
	return invocation, run
}

// @spec system-ssh-connectivity
// @ac AC-55
func TestDurableAdapterCommandPurpose(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-55", func(t *testing.T) {
		a := newAdapterBoundary(t, "normal")
		_, run := adapterCommand(t, a, true)
		a.f.Issue(a.descriptor)
		var verifications int
		if err := a.f.Pool.QueryRow(adapterCtx(t), `SELECT count(*) FROM credprotect_submissions WHERE kind='verification'`).Scan(&verifications); err != nil {
			t.Fatal(err)
		}
		calls := a.f.ValidationCalls()
		for n := int32(1); n <= 2; n++ {
			r, err := run(adapterCtx(t))
			if err != nil || !r.sent || !r.complete || r.status == nil || *r.status != 0 || r.execution != owssh.ExecutionEstablished || r.attempt.Settled.Recovery != uuid.Nil {
				t.Fatal("ordinary durable command refused or used verification recovery", err)
			}
			adapterWantRecorded(t, a, r.attempt.Submission, cp.KindOrdinary, cp.SudoCommand, cp.OutcomeVerified)
			if a.peer.sessions.Load() != n || a.peer.execs.Load() != n || a.peer.lines.Load() != n {
				t.Fatal("ordinary execution replayed or lost a password line")
			}
		}
		var after int
		if err := a.f.Pool.QueryRow(adapterCtx(t), `SELECT count(*) FROM credprotect_submissions WHERE kind='verification'`).Scan(&after); err != nil || after != verifications {
			t.Fatal("ordinary command reserved a verification allowance", err)
		}
		if a.profiles.commands != 2 || a.profiles.verifications != 0 || a.f.ValidationCalls() != calls {
			t.Fatal("command used wrong profile route or revalidated")
		}
		a.peer.mu.Lock()
		commands := append([]string{}, a.peer.commands...)
		a.peer.mu.Unlock()
		for _, cmd := range commands {
			if !containsAdapterCommand(cmd) {
				t.Fatal("command path executed verification instead")
			}
		}
		adapterWantPeer(t, a)
	})
}
func containsAdapterCommand(command string) bool {
	return strings.Contains(command, "/usr/bin/cat") && strings.Contains(command, "/etc/os-release")
}

// @spec system-ssh-connectivity
// @ac AC-55
func TestDurableAdapterCommandVerificationSeparation(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-55", func(t *testing.T) {
		for _, direction := range []string{"command-to-verify", "verify-to-command"} {
			t.Run(direction, func(t *testing.T) {
				a := newAdapterBoundary(t, "normal")
				_, command := adapterCommand(t, a, direction == "verify-to-command")
				descriptor := a.descriptor
				run := adapterVerifyRun(a)
				if direction == "verify-to-command" {
					var err error
					descriptor, err = owssh.DescribeSudoVerification(a.verification)
					if err != nil {
						t.Fatal(err)
					}
					run = command
				}
				a.fixedReference(a.f.Issue(descriptor))
				before := a.f.Snapshot()
				r, err := run(adapterCtx(t))
				if err == nil || r.attempt.Reserved || r.sent {
					t.Fatal("command and verification evidence interchanged", err)
				}
				adapterWantNoLaunch(t, a)
				adapterWantSnapshot(t, a, before)
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-55
func TestDurableAdapterCommandDescriptorMatrix(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-55", func(t *testing.T) {
		for _, field := range []string{"purpose", "host", "account", "format", "digest", "mode", "target"} {
			t.Run(field, func(t *testing.T) {
				a := newAdapterBoundary(t, "normal")
				_, run := adapterCommand(t, a, true)
				a.fixedReference(a.f.Issue(a.descriptor))
				a.protection.change = func(r *cp.Request) {
					b := *r.Sudo
					switch field {
					case "purpose":
						b.Descriptor.Purpose = cp.SudoVerify
					case "host":
						b.Descriptor.HostID = uuid.New()
					case "account":
						b.Descriptor.Username = "other"
					case "format":
						b.Descriptor.FormatVersion = "unapproved"
					case "digest":
						b.Descriptor.Digest[0] ^= 1
					case "mode":
						b.Descriptor.Mode = "cached"
					case "target":
						b.Descriptor.Target = "nobody"
					}
					r.Sudo = &b
				}
				before := a.f.Snapshot()
				r, err := run(adapterCtx(t))
				if err == nil || r.attempt.Reserved || r.sent {
					t.Fatal("command descriptor substitution admitted", field, err)
				}
				adapterWantNoLaunch(t, a)
				adapterWantSnapshot(t, a, before)
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-56
func TestDurableAdapterCommandInvalidationMatrix(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-56", func(t *testing.T) {
		for _, point := range []string{"lookup", "launch", "prompt"} {
			for _, action := range []string{"revoke", "expire"} {
				t.Run(point+"/"+action, func(t *testing.T) {
					a := newAdapterBoundary(t, "normal")
					_, run := adapterCommand(t, a, true)
					ref := a.f.Issue(a.descriptor)
					adapterInvalidationCase(t, a, ref, run, point, action, cp.KindOrdinary, cp.SudoCommand)
				})
			}
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-56
func TestDurableAdapterCommandRecordingFailures(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-56", func(t *testing.T) {
		for _, fault := range []string{"write", "rollback", "lost-ack"} {
			t.Run(fault, func(t *testing.T) {
				a := newAdapterBoundary(t, "normal")
				_, run := adapterCommand(t, a, true)
				a.f.Issue(a.descriptor)
				adapterRecordingCase(t, a, run, fault)
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-57
func TestDurableAdapterCommandCleanup(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-57", func(t *testing.T) {
		for _, mode := range []string{"lost-status", "signal", "numeric143"} {
			t.Run(mode, func(t *testing.T) {
				a := newAdapterBoundary(t, mode)
				_, run := adapterCommand(t, a, true)
				a.f.Issue(a.descriptor)
				r, err := run(adapterCtx(t))
				if err == nil || !r.sent || a.peer.execs.Load() != 1 || a.peer.lines.Load() != 1 || r.execution != owssh.ExecutionNotEstablished {
					t.Fatal("durable command uncertainty lost", err)
				}
				if mode == "numeric143" {
					if !r.complete || r.status == nil || *r.status != 143 {
						t.Fatal("numeric command status lost")
					}
				} else {
					if r.complete || r.status != nil {
						t.Fatal("numeric command status invented")
					}
					adapterWantClosed(t, a)
				}
				if mode == "signal" {
					var signal *cryptossh.ExitError
					if !errors.As(err, &signal) || signal.Signal() != "TERM" {
						t.Fatal("command signal evidence lost", err)
					}
				}
				outcome := cp.OutcomeUnknown
				if mode == "numeric143" {
					outcome = cp.OutcomeUnsuccessful
				}
				adapterWantRecorded(t, a, r.attempt.Submission, cp.KindOrdinary, cp.SudoCommand, outcome)
				adapterWantPeer(t, a)
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-55
// @ac AC-57
func TestDurableAdapterCommandReferenceMatrix(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-55", func(t *testing.T) { adapterCommandReferences(t) })
	t.Run("system-ssh-connectivity/AC-57", func(t *testing.T) { adapterCommandReferences(t) })
}
func adapterCommandReferences(t *testing.T) {
	t.Helper()
	for _, kind := range []string{"exact", "zero", "foreign-store", "other-account", "other-digest", "verify-purpose", "source", "account-epoch", "policy-epoch"} {
		t.Run(kind, func(t *testing.T) {
			a := newAdapterBoundary(t, "normal")
			_, run := adapterCommand(t, a, true)
			ref := a.f.Issue(a.descriptor)
			switch kind {
			case "zero":
				ref = cp.SudoProfileReference{}
			case "foreign-store":
				ref = a.f.ForeignStoreReference(a.descriptor)
			case "other-account":
				ref = a.f.OtherAccountReference(a.descriptor)
			case "other-digest":
				d := a.descriptor
				d.Digest[0] ^= 1
				ref = a.f.Issue(d)
			case "verify-purpose":
				d := a.descriptor
				d.Purpose = cp.SudoVerify
				ref = a.f.Issue(d)
			case "source":
				a.f.WithdrawSource()
			case "account-epoch":
				if err := a.f.Revoke(ref); err != nil {
					t.Fatal(err)
				}
			case "policy-epoch":
				if err := connprofile.NewStore(a.f.Pool).RecordSudoMode(adapterCtx(t), a.f.Account.HostID(), connprofile.SudoPassword); err != nil {
					t.Fatal(err)
				}
			}
			a.fixedReference(ref)
			before := a.f.Snapshot()
			calls := a.f.ValidationCalls()
			r, err := run(adapterCtx(t))
			if kind == "exact" {
				if err != nil || !r.attempt.Reserved || !r.sent || !r.complete || r.status == nil || *r.status != 0 || a.peer.sessions.Load() != 1 || a.peer.execs.Load() != 1 || a.peer.lines.Load() != 1 {
					t.Fatal("exact durable command refused", err)
				}
				adapterWantRecorded(t, a, r.attempt.Submission, cp.KindOrdinary, cp.SudoCommand, cp.OutcomeVerified)
				if a.profiles.commands != 1 || a.profiles.verifications != 0 {
					t.Fatal("command used verification profile")
				}
			} else {
				if err == nil || r.attempt.Reserved || r.sent {
					t.Fatal("command reference substitution admitted", kind, err)
				}
				adapterWantNoLaunch(t, a)
				adapterWantSnapshot(t, a, before)
			}
			if a.f.ValidationCalls() != calls {
				t.Fatal("command admission revalidated")
			}
			adapterWantPeer(t, a)
		})
	}
}
