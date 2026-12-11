//go:build openwatch_adapter_fixture

// @spec system-credential-protection

package credprotect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The container has private PID and mount namespaces, no network, no test
// database credentials and two read-only fixture files. SYS_ADMIN is used
// only to remount its own procfs. The helper then drops all capabilities
// and forbids new privileges before observing or hiding its child.
const visibilityImage = "ubuntu:24.04"

// Linux UAPI values from linux/capability.h and linux/prctl.h. The frozen
// standard-library syscall package does not name these constants.
const (
	visibilityCapSysPtrace  = 19
	visibilityCapSysAdmin   = 21
	visibilitySetNoNewPrivs = 38
)

type visibilityCommand struct {
	Action string
	PID    int
	Start  string
}

type visibilityReply struct {
	Owner       Owner
	Observer    Owner
	After       Owner
	Alive       bool
	ReadError   string
	StatError   string
	StatMissing bool
	Exists      bool
	Error       string
}

type visibilityKernel struct {
	input  io.WriteCloser
	output *json.Decoder
	owner  Owner
}

// Container start and the test body have separate budgets. Under load a bare
// docker run has taken 7 to 27 s before the container runs anything, and one
// shared 45 s budget let a slow start consume the body's time: run 8 failed
// with EOF and no output at 45.98 s. The body keeps its 45 s once the helper
// is ready.
var (
	visibilityDocker        = "docker"
	visibilityStartupBudget = 120 * time.Second
	visibilityBodyBudget    = 45 * time.Second
)

func startVisibilityKernel(t *testing.T, mode string) *visibilityKernel {
	t.Helper()
	k, err := startVisibilityKernelE(t, mode)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// startVisibilityKernelE starts the helper container and waits for its ready
// line. A startup failure reports how long it waited, whether docker created
// the container, and the container's state, so a slow start can be told apart
// from a helper that started and failed.
func startVisibilityKernelE(t *testing.T, mode string) (*visibilityKernel, error) {
	t.Helper()
	dir := t.TempDir()
	machine := filepath.Join(dir, "machine-id")
	if err := os.WriteFile(machine, []byte("00112233445566778899aabbccddeeff\n"), 0o644); err != nil {
		return nil, err
	}
	binary, err := os.Executable()
	if err != nil {
		return nil, err
	}
	cidfile := filepath.Join(dir, "cid")
	ctx, cancel := context.WithCancel(context.Background())
	run := exec.CommandContext(ctx, visibilityDocker, "run", "--rm", "-i", "--network=none",
		"--label=openwatch.test=credprotect-visibility", "--cidfile", cidfile,
		"--cap-add=SYS_ADMIN", "--cap-drop=SYS_PTRACE", "--security-opt=apparmor=unconfined",
		"--mount", "type=bind,source="+binary+",target=/visibility.test,readonly",
		"--mount", "type=bind,source="+machine+",target=/etc/machine-id,readonly",
		"--env=OPENWATCH_VISIBILITY_HELPER=controller", "--env=OPENWATCH_VISIBILITY_MODE="+mode,
		visibilityImage, "/visibility.test", "-test.run=^TestVisibilityKernelHelper$", "-test.timeout=35s")
	input, err := run.StdinPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	output, err := run.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	stderr := &bytes.Buffer{}
	run.Stderr = stderr
	started := time.Now()
	startup := time.AfterFunc(visibilityStartupBudget, cancel)
	if err := run.Start(); err != nil {
		startup.Stop()
		cancel()
		return nil, err
	}
	containerState := func() string {
		b, err := os.ReadFile(cidfile)
		if err != nil || len(bytes.TrimSpace(b)) == 0 {
			return "cidfile absent: docker had not created the container"
		}
		cid := strings.TrimSpace(string(b))
		inspectCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
		defer stop()
		state, err := exec.CommandContext(inspectCtx, visibilityDocker, "inspect", "--format",
			"{{.State.Status}} exit={{.State.ExitCode}} started={{.State.StartedAt}} error={{.State.Error}}", cid).CombinedOutput()
		if err != nil {
			return "cidfile present, container " + cid + " not inspectable: " + strings.TrimSpace(string(state))
		}
		return "cidfile present, container " + cid + ": " + strings.TrimSpace(string(state))
	}
	t.Cleanup(func() {
		_ = input.Close()
		if b, err := os.ReadFile(cidfile); err == nil {
			cleanupCtx, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			_ = exec.CommandContext(cleanupCtx, visibilityDocker, "rm", "-f", strings.TrimSpace(string(b))).Run()
		}
		cancel()
		_ = run.Wait()
	})
	k := &visibilityKernel{input: input, output: json.NewDecoder(output)}
	var ready visibilityReply
	if err := k.output.Decode(&ready); err != nil {
		startup.Stop()
		elapsed := time.Since(started).Round(10 * time.Millisecond)
		state := containerState()
		remaining, _ := io.ReadAll(io.MultiReader(k.output.Buffered(), output))
		cancel()
		_ = run.Wait()
		return nil, fmt.Errorf("visibility helper startup: %v after %v (startup budget %v); %s; stderr=%q stdout=%q",
			err, elapsed, visibilityStartupBudget, state, stderr, remaining)
	}
	// The body's budget starts now, so a slow start cannot spend it.
	if !startup.Stop() {
		return nil, fmt.Errorf("visibility helper startup budget %v ran out as it became ready", visibilityStartupBudget)
	}
	time.AfterFunc(visibilityBodyBudget, cancel)
	if ready.Error != "" {
		return nil, errors.New(ready.Error)
	}
	k.owner = ready.Owner
	if !k.owner.identityComplete() || !k.owner.sameDomain(ready.Observer) {
		return nil, fmt.Errorf("invalid fixture domain: %+v", ready)
	}
	return k, nil
}

func (k *visibilityKernel) call(c visibilityCommand) (visibilityReply, error) {
	if err := json.NewEncoder(k.input).Encode(c); err != nil {
		return visibilityReply{}, err
	}
	var r visibilityReply
	if err := k.output.Decode(&r); err != nil {
		return r, fmt.Errorf("visibility helper: %w", err)
	}
	if r.Error != "" {
		return r, errors.New(r.Error)
	}
	return r, nil
}
func (k *visibilityKernel) Self() (Owner, error) {
	r, err := k.call(visibilityCommand{Action: "self"})
	return r.Observer, err
}
func (k *visibilityKernel) Alive(pid int, start string) (bool, error) {
	r, err := k.call(visibilityCommand{Action: "alive", PID: pid, Start: start})
	if err != nil {
		return false, err
	}
	if r.ReadError != "" {
		return r.Alive, errors.New(r.ReadError)
	}
	return r.Alive, nil
}
func (k *visibilityKernel) action(t *testing.T, action string) visibilityReply {
	t.Helper()
	r, err := k.call(visibilityCommand{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// TestVisibilityKernelHelper has no effect in the ordinary test process.
// Its controller runs only as PID 1 of the disposable test container.
func TestVisibilityKernelHelper(t *testing.T) {
	switch os.Getenv("OPENWATCH_VISIBILITY_HELPER") {
	case "child":
		if err := visibilityPrctl(syscall.PR_SET_DUMPABLE, 1); err != nil {
			t.Fatal(err)
		}
		owner, err := SelfOwner()
		if err != nil {
			t.Fatal(err)
		}
		out, in := json.NewEncoder(os.Stdout), json.NewDecoder(os.Stdin)
		if err := out.Encode(owner); err != nil {
			t.Fatal(err)
		}
		var command string
		if err := in.Decode(&command); err != nil {
			t.Fatal(err)
		}
		if err := visibilityPrctl(syscall.PR_SET_DUMPABLE, 0); err != nil {
			t.Fatal(err)
		}
		if err := out.Encode("hidden"); err != nil {
			t.Fatal(err)
		}
		_ = in.Decode(&command)
	case "controller":
		if os.Getpid() != 1 {
			t.Fatal("refusing to change procfs outside the private PID namespace")
		}
		mode := os.Getenv("OPENWATCH_VISIBILITY_MODE")
		if mode != "1" && mode != "2" {
			t.Fatal("invalid hidepid fixture")
		}
		flags := uintptr(syscall.MS_REMOUNT | syscall.MS_NOSUID | syscall.MS_NODEV | syscall.MS_NOEXEC)
		if err := syscall.Mount("proc", "/proc", "proc", flags, "hidepid="+mode+",gid=65534"); err != nil {
			t.Fatal(err)
		}
		if err := visibilityPrctl(syscall.PR_CAPBSET_DROP, visibilityCapSysAdmin); err != nil {
			t.Fatal(err)
		}
		if got, err := visibilityPrctlResult(syscall.PR_CAPBSET_READ, visibilityCapSysPtrace); err != nil || got != 0 {
			t.Fatalf("ptrace capability is available: %d %v", got, err)
		}
		if err := visibilityPrctl(visibilitySetNoNewPrivs, 1); err != nil {
			t.Fatal(err)
		}
		// Use an ordinary UID and no supplementary groups, including no
		// membership in procfs's visibility-bypass group.
		if err := syscall.Setgroups(nil); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Setresgid(1000, 1000, 1000); err != nil {
			t.Fatal(err)
		}
		if err := syscall.Setresuid(1000, 1000, 1000); err != nil {
			t.Fatal(err)
		}
		if err := visibilityNoCapabilities(); err != nil {
			t.Fatal(err)
		}
		visibilityController(t)
	}
}

func visibilityPrctlResult(option, arg uintptr) (uintptr, error) {
	value, _, errno := syscall.Syscall6(syscall.SYS_PRCTL, option, arg, 0, 0, 0, 0)
	if errno != 0 {
		return value, errno
	}
	return value, nil
}
func visibilityPrctl(option, arg uintptr) error {
	_, err := visibilityPrctlResult(option, arg)
	return err
}
func visibilityNoCapabilities() error {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	for _, field := range []string{"CapEff:", "CapPrm:", "CapAmb:"} {
		found := false
		for _, line := range strings.Split(string(status), "\n") {
			if strings.HasPrefix(line, field) {
				found = true
				value, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, field)), 16, 64)
				if err != nil || value != 0 {
					return fmt.Errorf("visibility checker retains %s", field)
				}
			}
		}
		if !found {
			return fmt.Errorf("missing capability field %s", field)
		}
	}
	return nil
}

func visibilityController(t *testing.T) {
	t.Helper()
	child := exec.Command(os.Args[0], "-test.run=^TestVisibilityKernelHelper$", "-test.timeout=30s")
	child.Env = append(os.Environ(), "OPENWATCH_VISIBILITY_HELPER=child")
	input, err := child.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	child.Stderr = os.Stderr
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = input.Close(); _ = child.Process.Kill(); _ = child.Wait() }()
	childOut, childIn := json.NewEncoder(input), json.NewDecoder(output)
	var owner Owner
	if err := childIn.Decode(&owner); err != nil {
		t.Fatal(err)
	}
	observer, err := SelfOwner()
	if err != nil {
		t.Fatal(err)
	}
	out, in := json.NewEncoder(os.Stdout), json.NewDecoder(os.Stdin)
	if err := out.Encode(visibilityReply{Owner: owner, Observer: observer}); err != nil {
		t.Fatal(err)
	}
	for {
		var c visibilityCommand
		if err := in.Decode(&c); errors.Is(err, io.EOF) {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		r := visibilityReply{}
		switch c.Action {
		case "hide":
			if err := childOut.Encode("hide"); err != nil {
				t.Fatal(err)
			}
			var ack string
			if err := childIn.Decode(&ack); err != nil || ack != "hidden" {
				t.Fatalf("hide: %q %v", ack, err)
			}
			r.Observer, err = SelfOwner()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := processStart(owner.PID); err != nil {
				r.StatError = err.Error()
				r.StatMissing = errors.Is(err, os.ErrNotExist)
			}
			r.Exists = syscall.Kill(owner.PID, 0) == nil
			r.After, err = SelfOwner()
			if err != nil {
				t.Fatal(err)
			}
		case "self":
			r.Observer, err = SelfOwner()
			if err != nil {
				r.Error = err.Error()
			}
		case "alive":
			if c.PID != owner.PID {
				t.Fatal("refusing to probe a PID outside the fixture")
			}
			r.Alive, err = (LocalProcesses{}).Alive(c.PID, c.Start)
			if err != nil {
				r.ReadError = err.Error()
			}
		case "kill":
			if err := child.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			if err := child.Wait(); err == nil {
				t.Fatal("killed child succeeded")
			}
		default:
			t.Fatal("unknown visibility command")
		}
		if err := out.Encode(r); err != nil {
			t.Fatal(err)
		}
	}
}

func (k *visibilityKernel) hide(t *testing.T, mode string) {
	t.Helper()
	r := k.action(t, "hide")
	if !r.Exists || r.StatError == "" || r.StatMissing != (mode == "2") || !k.owner.sameDomain(r.Observer) || !k.owner.sameDomain(r.After) {
		t.Fatalf("fixture did not hide a live same-domain process: %+v", r)
	}
}

// @ac AC-48
func TestLocalProcesses_Visibility(t *testing.T) {
	t.Run("system-credential-protection/AC-48", func(t *testing.T) {
		for _, mode := range []string{"1", "2"} {
			t.Run("hidepid="+mode, func(t *testing.T) {
				k := startVisibilityKernel(t, mode)
				if alive, err := k.Alive(k.owner.PID, k.owner.Start); err != nil || !alive {
					t.Fatalf("visible child: %v %v", alive, err)
				}
				if alive, err := k.Alive(k.owner.PID, k.owner.Start+"0"); err != nil || alive {
					t.Fatalf("visible PID reuse: %v %v", alive, err)
				}
				k.hide(t, mode)
				if alive, err := k.Alive(k.owner.PID, k.owner.Start); err == nil || alive {
					t.Fatalf("hidden identity must be uncertain: %v %v", alive, err)
				}
				k.action(t, "kill")
				if alive, err := k.Alive(k.owner.PID, k.owner.Start); err != nil || alive {
					t.Fatalf("reaped child: %v %v", alive, err)
				}
			})
		}
	})
}

// @ac AC-48
func TestNativeOwner_Visibility(t *testing.T) {
	t.Run("system-credential-protection/AC-48", func(t *testing.T) {
		for _, mode := range []string{"1", "2"} {
			t.Run("hidepid="+mode, func(t *testing.T) {
				f := newFixture(t)
				k := startVisibilityKernel(t, mode)
				// The child supplies its actual kernel identity over the pipe.
				// Database I/O stays outside the networkless test container.
				registered := f.registeredProcess(k.owner)
				db := fixtureView(New(f.pool, WithClock(f.clock), WithProcesses(k)), f)
				c, h := f.cred("visibility"), f.host()
				req := f.req(c, h, pw(1), KindVerification)
				req.Owner = registered
				sub, err := db.Reserve(context.Background(), req)
				if err != nil {
					t.Fatal(err)
				}
				if err := db.Fence(context.Background(), sub.ID, FenceSSHPassword, fresh(Current{Active: true, Secret: pw(1)})); err != nil {
					t.Fatal(err)
				}
				k.hide(t, mode)
				before := f.releaseSnapshot()
				for range 2 {
					result, err := db.ReleaseIfTerminated(context.Background(), sub.ID)
					if !errors.Is(err, ErrNotTerminated) {
						t.Fatalf("hidden owner was accepted: result=%+v err=%v slotHeld=%v proofs=%d restrictions=%d",
							result, err, f.slotHeld(sub.ID),
							f.count(`SELECT count(*) FROM credprotect_termination_proofs WHERE submission_id=$1`, sub.ID),
							f.count(`SELECT count(*) FROM credprotect_restrictions WHERE submission_id=$1`, sub.ID))
					}
					if !reflect.DeepEqual(result, Result{}) {
						t.Fatalf("refused release returned effects: %+v", result)
					}
					f.wantReleaseSnapshot(before)
					if !f.slotHeld(sub.ID) || f.count(`SELECT count(*) FROM credprotect_termination_proofs WHERE submission_id=$1`, sub.ID) != 0 {
						t.Fatal("hidden owner was released or given proof")
					}
					f.clock.Advance(24 * time.Hour)
				}
				k.action(t, "kill")
				result, err := db.ReleaseIfTerminated(context.Background(), sub.ID)
				if err != nil || !result.Released || len(result.Blocks) != 1 {
					t.Fatalf("confirmed termination: %+v %v", result, err)
				}
				f.wantTerminationProof(sub.ID, registered)
			})
		}
	})
}
