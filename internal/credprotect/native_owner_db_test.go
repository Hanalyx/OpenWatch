//go:build openwatch_adapter_fixture

// @spec system-credential-protection

package credprotect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/retention"
	"github.com/Hanalyx/openwatch/internal/secretkey"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
)

func (f *fixture) registeredProcess(identity Owner) Owner {
	f.t.Helper()
	p := &fakeProcs{identity: &identity}
	got, err := fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(p)), f).RegisterOwner(context.Background())
	if err != nil {
		f.t.Fatal(err)
	}
	return got
}

// @ac AC-42
func TestNativeOwner_Registration(t *testing.T) {
	t.Run("system-credential-protection/AC-42", func(t *testing.T) {
		f := newFixture(t)
		ctx := context.Background()
		got, err := readRegisteredOwnerForTest(ctx, f.pool, owner.Registration)
		if err != nil || got != owner {
			t.Fatalf("stored registration: %+v %v", got, err)
		}
		another, err := f.store.RegisterOwner(ctx)
		if err != nil || another.Registration == owner.Registration || !another.sameDomain(owner) {
			t.Fatalf("fresh registration: %+v %v", another, err)
		}
		c, h := f.cred("ops"), f.host()
		for name, corrupt := range map[string]func(*Owner){
			"missing registration": func(o *Owner) { o.Registration = uuid.Nil },
			"unknown registration": func(o *Owner) { o.Registration = newID() },
			"machine":              func(o *Owner) { o.Machine = "m2" },
			"boot":                 func(o *Owner) { o.BootID = "b2" },
			"namespace":            func(o *Owner) { o.PIDNamespace = "pid:[2]" },
			"pid":                  func(o *Owner) { o.PID++ },
			"start":                func(o *Owner) { o.Start = "200" },
		} {
			t.Run(name, func(t *testing.T) {
				r := f.req(c, h, pw(1), KindVerification)
				corrupt(&r.Owner)
				before := f.releaseSnapshot()
				_, err := f.store.Reserve(ctx, r)
				f.wantRefused(err, ErrInvalid)
				f.wantReleaseSnapshot(before)
			})
		}
		for _, missing := range []string{"machine", "boot", "namespace", "pid", "start"} {
			identity := owner
			switch missing {
			case "machine":
				identity.Machine = ""
			case "boot":
				identity.BootID = ""
			case "namespace":
				identity.PIDNamespace = ""
			case "pid":
				identity.PID = 0
			case "start":
				identity.Start = ""
			}
			before := f.releaseSnapshot()
			db := fixtureView(New(f.pool, WithProcesses(&fakeProcs{identity: &identity})), f)
			registered, err := db.RegisterOwner(ctx)
			if !errors.Is(err, ErrInvalid) || registered != (Owner{}) {
				t.Fatalf("incomplete %s accepted: %+v %v", missing, registered, err)
			}
			f.wantReleaseSnapshot(before)
		}
		for _, lost := range []bool{false, true} {
			db := fixtureView(New(commitFault{pool: f.pool, afterCommit: lost}, WithClock(f.clock), WithProcesses(f.procs)), f)
			before := f.count(`SELECT count(*) FROM credprotect_owner_registrations`)
			registered, err := db.RegisterOwner(ctx)
			if err == nil || registered != (Owner{}) {
				t.Fatalf("failed registration returned identity: %+v %v", registered, err)
			}
			want := before
			if lost {
				want++
			}
			if f.count(`SELECT count(*) FROM credprotect_owner_registrations`) != want {
				t.Fatal("registration commit fault did not behave as injected")
			}
		}
		sub := f.reserve(c, h, pw(1), KindVerification)
		for _, sql := range []string{
			`UPDATE credprotect_owner_registrations SET boot_id = 'changed' WHERE id = $1`,
			`UPDATE credprotect_submissions SET owner_registration_id = NULL WHERE owner_registration_id = $1`,
			`UPDATE credprotect_submissions SET owner_start = 'changed' WHERE owner_registration_id = $1`,
		} {
			before := f.releaseSnapshot()
			if _, err := f.pool.Exec(ctx, sql, owner.Registration); err == nil {
				t.Fatal("registered owner could change")
			}
			f.wantReleaseSnapshot(before)
		}
		f.settle(sub.ID, OutcomeUnknown)
		legacy := f.legacySubmission(sub.ID)
		if _, err := f.pool.Exec(ctx, `UPDATE credprotect_submissions SET owner_registration_id = $2 WHERE id = $1`, legacy, owner.Registration); err == nil {
			t.Fatal("legacy identity was filled from the current registration")
		}
	})
}

func readRegisteredOwnerForTest(ctx context.Context, pool *pgxpool.Pool, id uuid.UUID) (Owner, error) {
	tx, err := pool.Begin(ctx)
	if err != nil {
		return Owner{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	return readOwner(ctx, tx, id)
}

// @ac AC-43
func TestNativeOwner_DomainAndLegacy(t *testing.T) {
	t.Run("system-credential-protection/AC-43", func(t *testing.T) {
		for _, mismatch := range []string{"machine", "boot", "namespace", "missing boot", "missing namespace", "read failure", "domain changed"} {
			t.Run(mismatch, func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.reserve(c, h, pw(1), KindVerification)
				f.procs.kill(owner.PID)
				observer := owner
				switch mismatch {
				case "machine":
					observer.Machine = "m2"
				case "boot":
					observer.BootID = "b2"
				case "namespace":
					observer.PIDNamespace = "pid:[2]"
				case "missing boot":
					observer.BootID = ""
				case "missing namespace":
					observer.PIDNamespace = ""
				}
				var p Processes = &fakeProcs{identity: &observer}
				if mismatch == "read failure" {
					p = failingProcs{}
				}
				if mismatch == "domain changed" {
					p = &changingDomain{owner: observer}
				}
				before := f.releaseSnapshot()
				_, err := fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(p)), f).ReleaseIfTerminated(context.Background(), sub.ID)
				f.wantRefused(err, ErrNotTerminated)
				f.wantReleaseSnapshot(before)
			})
		}
		t.Run("conflicting boot registrations remain disqualifying", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			conflict := owner
			conflict.BootID = "b2"
			f.registeredProcess(conflict)
			f.procs.kill(owner.PID)
			before := f.releaseSnapshot()
			_, err := f.store.ReleaseIfTerminated(context.Background(), sub.ID)
			f.wantRefused(err, ErrNotTerminated)
			f.wantReleaseSnapshot(before)
			if err := retention.NewSweeper(f.pool, nil).Sweep(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.wantReleaseSnapshot(before)
		})
		t.Run("legacy never gains a domain", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			original := f.reserve(c, h, pw(1), KindVerification)
			f.settle(original.ID, OutcomeUnknown)
			legacy := f.legacySubmission(original.ID)
			f.procs.kill(owner.PID)
			f.clock.Advance(6 * time.Minute)
			if _, err := f.store.Expire(context.Background()); err != nil {
				t.Fatal(err)
			}
			before := f.releaseSnapshot()
			_, err := f.store.ReleaseIfTerminated(context.Background(), legacy)
			f.wantRefused(err, ErrNotTerminated)
			_, err = f.store.ReleaseIfUntransmittable(context.Background(), legacy)
			f.wantRefused(err, ErrNotUntransmittable)
			f.wantReleaseSnapshot(before)
			f.wantRefused(f.request(c, h, pw(1)), ErrCooldown)
			f.clock.Advance(Cooldown + time.Second)
			f.wantRefused(f.request(c, h, pw(1)), ErrAllowanceUsed)
			if !f.slotHeld(legacy) {
				t.Fatal("legacy slot was released")
			}
		})
		t.Run("live owner survives lost database connections and time", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			f.pool.Reset()
			f.clock.Advance(24 * time.Hour)
			if _, err := f.store.Expire(context.Background()); err != nil {
				t.Fatal(err)
			}
			before := f.releaseSnapshot()
			_, err := f.store.ReleaseIfTerminated(context.Background(), sub.ID)
			f.wantRefused(err, ErrNotTerminated)
			f.wantReleaseSnapshot(before)
		})
	})
}

type changingDomain struct {
	owner Owner
	reads int
}

func (p *changingDomain) Self() (Owner, error) {
	p.reads++
	o := p.owner
	if p.reads > 1 {
		o.BootID = "changed"
	}
	return o, nil
}
func (*changingDomain) Alive(int, string) (bool, error) { return false, nil }

// nativeWorker uses the same test binary, its real kernel identity and a real
// database transaction. Its one-byte transport runs only after its fence.
type nativeWorker struct {
	cmd    *exec.Cmd
	input  io.WriteCloser
	output *json.Decoder
	raw    io.Reader
	owner  Owner
}
type nativeCommand struct {
	Submission uuid.UUID
	Address    string
}
type nativeReport struct {
	Phase  string
	Result Result
}

var nativeSecret = keySecret(250)

func startNativeWorker(t *testing.T, f *fixture) *nativeWorker {
	t.Helper()
	cmd := exec.CommandContext(boundedCtx(t), os.Args[0], "-test.run=^TestNativeOwnerWorker$", "-test.timeout=25s")
	cmd.Env = append(os.Environ(), "OPENWATCH_NATIVE_WORKER=1", "OPENWATCH_NATIVE_WORKER_DSN="+f.pool.Config().ConnString(), "OPENWATCH_NATIVE_WORKER_DEK="+f.dekPath)
	cmd.Stderr = os.Stderr
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = input.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
	w := &nativeWorker{cmd: cmd, input: input, output: json.NewDecoder(output), raw: output}
	if err := w.output.Decode(&w.owner); err != nil {
		t.Fatal(err)
	}
	if !w.owner.complete() || w.owner.PID != cmd.Process.Pid {
		t.Fatalf("wrong worker registration: %+v", w.owner)
	}
	return w
}
func (w *nativeWorker) command(t *testing.T, c nativeCommand) {
	t.Helper()
	if err := json.NewEncoder(w.input).Encode(c); err != nil {
		t.Fatal(err)
	}
}
func (w *nativeWorker) report(t *testing.T, phase string) Result {
	t.Helper()
	var r nativeReport
	if err := w.output.Decode(&r); err != nil {
		rest, _ := io.ReadAll(io.MultiReader(w.output.Buffered(), w.raw))
		t.Fatalf("worker report: %v; remaining output: %s", err, rest)
	}
	if r.Phase != phase {
		t.Fatalf("worker phase %q, want %q", r.Phase, phase)
	}
	return r.Result
}

// TestNativeOwnerWorker runs only when launched by startNativeWorker. The
// ordinary test invocation returns without creating a process or database.
func TestNativeOwnerWorker(t *testing.T) {
	if os.Getenv("OPENWATCH_NATIVE_WORKER") != "1" {
		return
	}
	ctx := boundedCtx(t)
	pool, err := pgxpool.New(ctx, os.Getenv("OPENWATCH_NATIVE_WORKER_DSN"))
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store := New(pool)
	registered, err := store.RegisterOwner(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out, in := json.NewEncoder(os.Stdout), json.NewDecoder(os.Stdin)
	if err := out.Encode(registered); err != nil {
		t.Fatal(err)
	}
	var cmd nativeCommand
	if err := in.Decode(&cmd); err != nil {
		t.Fatal(err)
	}
	if err := secretkey.LoadFromFile(os.Getenv("OPENWATCH_NATIVE_WORKER_DEK")); err != nil {
		t.Fatal(err)
	}
	binding, err := readBinding(ctx, pool, cmd.Submission)
	if err != nil {
		t.Fatal(err)
	}
	account, err := store.PrepareAccount(ctx, binding.account.host, binding.account.credential)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := store.PrepareAuthentication(ctx, account, SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Fence(ctx, cmd.Submission, FenceSSHPublicKey, auth); err != nil {
		t.Fatal(err)
	}
	submission := cmd.Submission
	if err := out.Encode(nativeReport{Phase: "fenced"}); err != nil {
		t.Fatal(err)
	}
	if err := in.Decode(&cmd); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", cmd.Address, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	result, err := store.Settle(ctx, submission, OutcomeVerified)
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Encode(nativeReport{Phase: "settled", Result: result}); err != nil {
		t.Fatal(err)
	}
}

func awaitStopped(t *testing.T, pid int) {
	t.Helper()
	ctx := boundedCtx(t)
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
		if err != nil {
			t.Fatal(err)
		}
		i := strings.LastIndexByte(string(stat), ')')
		if i >= 0 && strings.HasPrefix(string(stat)[i+1:], " T ") {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("worker did not stop")
		case <-tick.C:
		}
	}
}

// @ac AC-44
func TestNativeOwner_KilledAndStopped(t *testing.T) {
	t.Run("system-credential-protection/AC-44", func(t *testing.T) {
		t.Run("killed after fence records same-domain proof", func(t *testing.T) {
			f := newFixture(t)
			f.store = fixtureView(New(f.pool), f)
			w := startNativeWorker(t, f)
			c, h := f.cred("ops"), f.host()
			req := f.req(c, h, nativeSecret, KindVerification)
			req.Owner = w.owner
			sub, err := f.store.Reserve(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
			w.command(t, nativeCommand{Submission: sub.ID})
			w.report(t, "fenced")
			if err := w.cmd.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := w.cmd.Wait(); err == nil {
				t.Fatal("killed worker exited successfully")
			}
			res, err := f.store.ReleaseIfTerminated(context.Background(), sub.ID)
			if err != nil || !res.Released || len(res.Blocks) != 1 {
				t.Fatalf("native release: %+v %v", res, err)
			}
			f.wantTerminationProof(sub.ID, w.owner)
			if f.slotHeld(sub.ID) || str(f.submissionField(sub.ID, "ended_reason")) != PrerequisiteTermination || f.allowanceRows(sub.ID) != 0 {
				t.Fatal("termination slot, reason or allowance wrong")
			}
			before := f.releaseSnapshot()
			if res, err := f.store.ReleaseIfTerminated(context.Background(), sub.ID); err != nil || res.Released {
				t.Fatalf("repeat: %+v %v", res, err)
			}
			f.wantReleaseSnapshot(before)
		})
		for _, override := range []bool{false, true} {
			t.Run(fmt.Sprintf("SIGSTOP then SIGCONT override %v", override), func(t *testing.T) {
				f := newFixture(t)
				f.store = fixtureView(New(f.pool), f)
				w := startNativeWorker(t, f)
				c, h := f.cred("ops"), f.host()
				req := f.req(c, h, nativeSecret, KindVerification)
				req.Owner = w.owner
				req.TTL = 3 * time.Second
				sub, err := f.store.Reserve(context.Background(), req)
				if err != nil {
					t.Fatal(err)
				}
				w.command(t, nativeCommand{Submission: sub.ID})
				w.report(t, "fenced")
				if err := w.cmd.Process.Signal(syscall.SIGSTOP); err != nil {
					t.Fatal(err)
				}
				awaitStopped(t, w.owner.PID)
				f.untilDatabaseTime(boundedCtx(t), sub.Deadline)
				if n, err := f.store.Expire(context.Background()); err != nil || n != 1 {
					t.Fatalf("expiry %d %v", n, err)
				}
				if override {
					if err := f.store.Override(context.Background(), sub.ID, f.user, "stopped worker test", true); err != nil {
						t.Fatal(err)
					}
				}
				before := f.releaseSnapshot()
				_, err = f.store.ReleaseIfTerminated(context.Background(), sub.ID)
				f.wantRefused(err, ErrNotTerminated)
				f.wantReleaseSnapshot(before)
				if st := f.status(c, h, nativeSecret); st.O != boolInt(override) || st.K != 1 {
					t.Fatalf("stopped bound K=%d O=%d", st.K, st.O)
				}
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = listener.Close() }()
				var count atomic.Int32
				seen := make(chan error, 2)
				go func() {
					for {
						conn, err := listener.Accept()
						if err != nil {
							return
						}
						buf := make([]byte, 1)
						_, err = io.ReadFull(conn, buf)
						_ = conn.Close()
						count.Add(1)
						seen <- err
					}
				}()
				w.command(t, nativeCommand{Address: listener.Addr().String()})
				if err := w.cmd.Process.Signal(syscall.SIGCONT); err != nil {
					t.Fatal(err)
				}
				report := w.report(t, "settled")
				if err := w.cmd.Wait(); err != nil {
					t.Fatal(err)
				}
				if err := receive(t, boundedCtx(t), seen); err != nil {
					t.Fatal(err)
				}
				if count.Load() != 1 || !report.Late || !report.Released || report.Recovery != uuid.Nil {
					t.Fatalf("resume count=%d result=%+v", count.Load(), report)
				}
				if st := f.status(c, h, nativeSecret); st.O != 0 || st.Mode != ModeBlocked {
					t.Fatalf("late report changed protection: %+v", st)
				}
				if f.count(`SELECT count(*) FROM credprotect_termination_proofs`) != 0 || str(f.submissionField(sub.ID, "ended_reason")) != PrerequisiteOwner {
					t.Fatal("live process was given a termination proof")
				}
			})
		}
	})
}
func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (f *fixture) wantTerminationProof(id uuid.UUID, o Owner) {
	f.t.Helper()
	var registration uuid.UUID
	var source, machine, boot, namespace string
	var at time.Time
	err := f.pool.QueryRow(context.Background(), `SELECT owner_registration_id,source,machine_id,boot_id,pid_namespace,proved_at
        FROM credprotect_termination_proofs WHERE submission_id=$1`, id).Scan(&registration, &source, &machine, &boot, &namespace, &at)
	if err != nil || registration != o.Registration || source != "native_proc" || machine != o.Machine || boot != o.BootID || namespace != o.PIDNamespace || at.IsZero() {
		f.t.Fatalf("wrong native proof: %s %s %s %s %s %s %v", registration, source, machine, boot, namespace, at, err)
	}
}

// Keep the compile-time assertion here so a native provider cannot silently
// fall back to the old machine-ID-only process interface.
var _ Processes = LocalProcesses{}

// @ac AC-45
func TestNativeOwner_AtomicAndPreserved(t *testing.T) {
	t.Run("system-credential-protection/AC-45", func(t *testing.T) {
		for _, origin := range []string{OriginInitial, OriginOperator} {
			for _, expired := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s prior expiry %v", origin, expired), func(t *testing.T) {
					f := newFixture(t)
					c, h := f.cred("ops"), f.host()
					if origin == OriginOperator {
						f.block(c, h, pw(1))
						if err := f.request(c, h, pw(1)); err != nil {
							t.Fatal(err)
						}
					}
					sub := f.reserve(c, h, pw(1), KindVerification)
					if err := f.store.Fence(context.Background(), sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
						t.Fatal(err)
					}
					var before map[string]string
					if expired {
						f.clock.Advance(6 * time.Minute)
						if n, err := f.store.Expire(context.Background()); err != nil || n != 1 {
							t.Fatalf("expiry %d %v", n, err)
						}
						before = f.releaseSnapshot()
					}
					if err := f.store.Override(context.Background(), sub.ID, f.user, "termination test", true); err != nil {
						t.Fatal(err)
					}
					if f.status(c, h, pw(1)).O != 1 {
						t.Fatal("override did not count unresolved owner")
					}
					f.procs.kill(owner.PID)
					res, err := f.store.ReleaseIfTerminated(context.Background(), sub.ID)
					if err != nil || !res.Released || res.Recovery != uuid.Nil {
						t.Fatalf("release %+v %v", res, err)
					}
					f.wantTerminationProof(sub.ID, owner)
					if f.slotHeld(sub.ID) || f.status(c, h, pw(1)).O != 0 || str(f.submissionField(sub.ID, "ended_reason")) != PrerequisiteTermination {
						t.Fatal("proof did not end the overridden attempt")
					}
					if f.allowanceRows(sub.ID) != boolInt(origin == OriginOperator) {
						t.Fatal("proof spent or refunded allowance")
					}
					if expired {
						for _, table := range []string{"credprotect_restrictions", "credprotect_recoveries", "credprotect_verified_secrets"} {
							if f.releaseSnapshot()[table] != before[table] {
								t.Fatalf("proof changed %s", table)
							}
						}
						if str(f.submissionField(sub.ID, "outcome_by")) != "expiry" {
							t.Fatal("expiry evidence overwritten")
						}
					} else if str(f.submissionField(sub.ID, "outcome_by")) != "termination" {
						t.Fatal("termination did not record unknown")
					}
					for _, table := range []string{"credprotect_owner_registrations", "credprotect_termination_proofs"} {
						policy, ok := retention.Lookup(table)
						if !ok || policy.State != retention.StateNever {
							t.Fatalf("%s can be swept", table)
						}
					}
					before = f.releaseSnapshot()
					if err := retention.NewSweeper(f.pool, nil).Sweep(context.Background()); err != nil {
						t.Fatal(err)
					}
					f.clock.Advance(24 * time.Hour)
					again, err := f.store.ReleaseIfTerminated(context.Background(), sub.ID)
					if err != nil || again.Released {
						t.Fatalf("repeat %+v %v", again, err)
					}
					f.wantReleaseSnapshot(before)
					f.wantMode(c, h, pw(1), ModeBlocked)
				})
			}
		}
		for _, point := range []string{"effects", "ending", "proof", "commit", "lost reply"} {
			t.Run("failure at "+point, func(t *testing.T) {
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.reserve(c, h, pw(1), KindVerification)
				f.procs.kill(owner.PID)
				before := f.releaseSnapshot()
				db := f.store
				if point == "commit" || point == "lost reply" {
					db = fixtureView(New(commitFault{pool: f.pool, afterCommit: point == "lost reply"}, WithClock(f.clock), WithProcesses(f.procs)), f)
				} else {
					table, event, when := "credprotect_termination_proofs", "INSERT", ""
					if point == "effects" {
						table = "credprotect_restrictions"
					}
					if point == "ending" {
						table, event, when = "credprotect_submissions", "UPDATE", "WHEN (NEW.ended_reason = 'termination')"
					}
					if _, err := f.pool.Exec(context.Background(), `CREATE FUNCTION cp_test_native_failure() RETURNS trigger LANGUAGE plpgsql AS $$
                        BEGIN RAISE EXCEPTION 'injected native proof failure'; END $$;
                        CREATE TRIGGER cp_test_native_failure BEFORE `+event+` ON `+table+`
                        FOR EACH ROW `+when+` EXECUTE FUNCTION cp_test_native_failure()`); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() {
						if _, err := f.pool.Exec(context.Background(), `DROP TRIGGER cp_test_native_failure ON `+table+`; DROP FUNCTION cp_test_native_failure()`); err != nil {
							t.Error(err)
						}
					})
				}
				res, err := db.ReleaseIfTerminated(context.Background(), sub.ID)
				if err == nil || !reflect.DeepEqual(res, Result{}) {
					t.Fatalf("fault result %+v %v", res, err)
				}
				if point == "lost reply" {
					f.wantTerminationProof(sub.ID, owner)
					if f.slotHeld(sub.ID) {
						t.Fatal("lost acknowledgment did not commit")
					}
					before = f.releaseSnapshot()
					res, err = f.store.ReleaseIfTerminated(context.Background(), sub.ID)
					if err != nil || res.Released {
						t.Fatalf("retry %+v %v", res, err)
					}
				}
				f.wantReleaseSnapshot(before)
			})
		}
	})
}

type nativeResult struct {
	res Result
	err error
}

// @ac AC-46
func TestNativeOwner_Concurrent(t *testing.T) {
	t.Run("system-credential-protection/AC-46", func(t *testing.T) {
		t.Run("two releases", func(t *testing.T) {
			ctx := boundedCtx(t)
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			f.procs.kill(owner.PID)
			hold := f.holdTx(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, "credprotect:ops")
			done := make(chan nativeResult, 2)
			for range 2 {
				go func() { r, err := f.store.ReleaseIfTerminated(ctx, sub.ID); done <- nativeResult{r, err} }()
			}
			hold.awaitNWaiters(ctx, 2)
			hold.release(ctx)
			released := 0
			for range 2 {
				r := receive(t, ctx, done)
				if r.err != nil {
					t.Fatal(r.err)
				}
				if r.res.Released {
					released++
				}
			}
			if released != 1 || f.count(`SELECT count(*) FROM credprotect_termination_proofs WHERE submission_id=$1`, sub.ID) != 1 {
				t.Fatal("concurrent proof was not idempotent")
			}
		})
		for _, releaseFirst := range []bool{false, true} {
			t.Run(fmt.Sprintf("settlement race release first %v", releaseFirst), func(t *testing.T) {
				ctx := boundedCtx(t)
				f := newFixture(t)
				c, h := f.cred("ops"), f.host()
				sub := f.reserve(c, h, pw(1), KindVerification)
				f.clock.Advance(6 * time.Minute)
				if _, err := f.store.Expire(ctx); err != nil {
					t.Fatal(err)
				}
				f.procs.kill(owner.PID)
				match := "SET late_outcome = $2"
				if releaseFirst {
					match = "ended_reason = 'termination'"
				}
				gate := &writeGate{pool: f.pool, match: match, entered: make(chan int32, 1), proceed: make(chan struct{})}
				db := fixtureView(New(gate, WithClock(f.clock), WithProcesses(f.procs)), f)
				ownerDone, releaseDone := make(chan nativeResult, 1), make(chan nativeResult, 1)
				settle := func(store *Store) {
					r, err := store.Settle(ctx, sub.ID, OutcomeVerified)
					ownerDone <- nativeResult{r, err}
				}
				release := func(store *Store) {
					r, err := store.ReleaseIfTerminated(ctx, sub.ID)
					releaseDone <- nativeResult{r, err}
				}
				if releaseFirst {
					go release(db.Store)
				} else {
					go settle(db.Store)
				}
				pid := receive(t, ctx, gate.entered)
				if releaseFirst {
					go settle(f.store.Store)
				} else {
					go release(f.store.Store)
				}
				(&lockHolder{t: t, f: f, pid: pid}).awaitNWaiters(ctx, 1)
				close(gate.proceed)
				a, b := receive(t, ctx, ownerDone), receive(t, ctx, releaseDone)
				if a.err != nil || b.err != nil || !a.res.Late || a.res.Released == releaseFirst || b.res.Released != releaseFirst {
					t.Fatalf("owner %+v %v release %+v %v", a.res, a.err, b.res, b.err)
				}
				if str(f.submissionField(sub.ID, "late_outcome")) != "verified" || a.res.Recovery != uuid.Nil {
					t.Fatal("late report lost or granted recovery")
				}
				if releaseFirst {
					f.wantTerminationProof(sub.ID, owner)
				} else if f.count(`SELECT count(*) FROM credprotect_termination_proofs`) != 0 {
					t.Fatal("owner report replaced by proof")
				}
				before := f.releaseSnapshot()
				_, err := f.store.ReleaseIfTerminated(ctx, sub.ID)
				if err != nil {
					t.Fatal(err)
				}
				f.wantReleaseSnapshot(before)
			})
		}
		t.Run("duplicate registration commits before proof", func(t *testing.T) {
			ctx := boundedCtx(t)
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			sub := f.reserve(c, h, pw(1), KindVerification)
			f.procs.kill(owner.PID)
			conflict := owner
			conflict.BootID = "b2"
			gate := &writeGate{pool: f.pool, match: "INSERT INTO credprotect_owner_registrations", entered: make(chan int32, 1), proceed: make(chan struct{})}
			t.Cleanup(func() {
				select {
				case <-gate.proceed:
				default:
					close(gate.proceed)
				}
			})
			registering := fixtureView(New(gate, WithClock(f.clock), WithProcesses(&fakeProcs{identity: &conflict})), f)
			registered := make(chan error, 1)
			go func() { _, err := registering.RegisterOwner(ctx); registered <- err }()
			pid := receive(t, ctx, gate.entered)
			released := make(chan error, 1)
			go func() { _, err := f.store.ReleaseIfTerminated(ctx, sub.ID); released <- err }()
			(&lockHolder{t: t, f: f, pid: pid}).awaitWaiter(ctx, "", time.Now().Add(time.Minute), released)
			close(gate.proceed)
			if err := receive(t, ctx, registered); err != nil {
				t.Fatal(err)
			}
			f.wantRefused(receive(t, ctx, released), ErrNotTerminated)
			if !f.slotHeld(sub.ID) || f.count(`SELECT count(*) FROM credprotect_termination_proofs`) != 0 {
				t.Fatal("duplicate registration raced past proof")
			}
		})
	})
}

// @ac AC-47
func TestNativeOwner_RecoveryPrerequisite(t *testing.T) {
	t.Run("system-credential-protection/AC-47", func(t *testing.T) {
		t.Run("valid proof permits one follow-up", func(t *testing.T) {
			f := newFixture(t)
			c, h := f.cred("ops"), f.host()
			initial := f.uncertainInitial(c, h, pw(1), "termination")
			f.wantTerminationProof(initial.ID, owner)
			f.clock.Advance(Cooldown + time.Second)
			if err := f.request(c, h, pw(1)); err != nil {
				t.Fatal(err)
			}
			f.procs.alive[owner.PID] = owner.Start
			sub := f.reserve(c, h, pw(1), KindVerification)
			if err := f.store.Fence(context.Background(), sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
				t.Fatal(err)
			}
			if res := f.settle(sub.ID, OutcomeVerified); res.Recovery == uuid.Nil {
				t.Fatal("valid proof did not permit exact recovery")
			}
			f.wantMode(c, h, pw(1), ModeActive)
		})
		for _, phase := range []string{"request", "reserve", "fence"} {
			t.Run("missing proof refuses "+phase, func(t *testing.T) {
				f := newFixture(t)
				ctx := context.Background()
				c, h := f.cred("ops"), f.host()
				initial := f.uncertainInitial(c, h, pw(1), "termination")
				f.clock.Advance(Cooldown + time.Second)
				var sub Submission
				if phase != "request" {
					if err := f.request(c, h, pw(1)); err != nil {
						t.Fatal(err)
					}
				}
				if phase == "fence" {
					sub = f.reserve(c, h, pw(1), KindVerification)
				}
				if _, err := f.pool.Exec(ctx, `DELETE FROM credprotect_termination_proofs WHERE submission_id=$1`, initial.ID); err != nil {
					t.Fatal(err)
				}
				before := f.releaseSnapshot()
				var err error
				switch phase {
				case "request":
					err = f.request(c, h, pw(1))
				case "reserve":
					_, err = f.store.Reserve(ctx, f.req(c, h, pw(1), KindVerification))
				case "fence":
					err = f.store.Fence(ctx, sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)}))
				}
				if !errors.Is(err, ErrRecoveryPrerequisite) {
					t.Fatalf("%s accepted without proof: %v", phase, err)
				}
				f.wantReleaseSnapshot(before)
			})
		}
		t.Run("proof and registration bindings cannot be changed", func(t *testing.T) {
			f := newFixture(t)
			ctx := context.Background()
			c, h := f.cred("ops"), f.host()
			sub := f.uncertainInitial(c, h, pw(1), "termination")
			for _, sql := range []string{
				`UPDATE credprotect_termination_proofs SET boot_id='wrong' WHERE submission_id=$1`,
				`UPDATE credprotect_termination_proofs SET proved_at=proved_at+interval '1 day' WHERE submission_id=$1`,
				`INSERT INTO credprotect_termination_proofs SELECT * FROM credprotect_termination_proofs WHERE submission_id=$1`,
			} {
				before := f.releaseSnapshot()
				if _, err := f.pool.Exec(ctx, sql, sub.ID); err == nil {
					t.Fatal("native proof could be changed or duplicated")
				}
				f.wantReleaseSnapshot(before)
			}
			if _, err := f.pool.Exec(ctx, `DELETE FROM credprotect_termination_proofs WHERE submission_id=$1`, sub.ID); err != nil {
				t.Fatal(err)
			}
			for _, column := range []string{"owner_registration_id", "boot_id", "pid_namespace", "source"} {
				registration, boot, namespace, source := owner.Registration, owner.BootID, owner.PIDNamespace, "native_proc"
				switch column {
				case "owner_registration_id":
					registration = newID()
				case "boot_id":
					boot = "wrong"
				case "pid_namespace":
					namespace = "pid:[2]"
				case "source":
					source = "heartbeat"
				}
				if _, err := f.pool.Exec(ctx, `INSERT INTO credprotect_termination_proofs
                    (submission_id,owner_registration_id,source,machine_id,boot_id,pid_namespace,proved_at)
                    VALUES ($1,$2,$3,$4,$5,$6,$7)`, sub.ID, registration, source, owner.Machine, boot, namespace, f.clock.Now()); err == nil {
					t.Fatalf("proof with bad %s accepted", column)
				}
			}
		})
	})
}
