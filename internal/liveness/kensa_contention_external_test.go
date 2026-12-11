package liveness_test

import (
	"context"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/correlation"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/intelligence/collector"
	"github.com/Hanalyx/openwatch/internal/intelligence/discovery"
	"github.com/Hanalyx/openwatch/internal/kensa"
	"github.com/Hanalyx/openwatch/internal/knownhosts"
	"github.com/Hanalyx/openwatch/internal/liveness"
	"github.com/Hanalyx/openwatch/internal/protectedread/readfixture"
	"github.com/Hanalyx/openwatch/internal/queue"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	"github.com/Hanalyx/openwatch/internal/sshprivilege"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
)

// @spec system-credential-protection
// @ac AC-111
func TestKensaAndInventoryShareDirectoryAdmission(t *testing.T) {
	t.Run("system-credential-protection/AC-111", func(t *testing.T) {
		entered, release := make(chan struct{}), make(chan struct{})
		var once sync.Once
		// A non-root account whose sudo asks for a password. Under the scan
		// split this is how a scan is refused (fail closed, no password
		// sent); before it, the root fixture's commands were refused as
		// unsupported by the reviewed catalog.
		f := readfixture.NewWithAuthBarrier(t, func(s gossh.Session) {
			if strings.Contains(s.RawCommand(), "/usr/bin/id") {
				_, _ = io.WriteString(s, "1000\n")
				_ = s.Exit(0)
				return
			}
			_, _ = io.WriteString(s.Stderr(), "sudo: a password is required\n")
			_ = s.Exit(1)
		}, func(gossh.Context) { once.Do(func() { close(entered); <-release }) })
		unhold := sync.OnceFunc(func() { close(release) })
		defer unhold()
		ctx := context.Background()
		store := f.Process.Observations()
		directory, _, e := store.CreateDirectory(ctx, "kensa-fixture-directory", "ops")
		if e != nil {
			t.Fatal(e)
		}
		account, e := store.PrepareAccount(ctx, f.Host, f.Credential)
		if e != nil {
			t.Fatal(e)
		}
		var actor uuid.UUID
		if e = f.Pool.QueryRow(ctx, "SELECT created_by FROM hosts WHERE id=$1", f.Host).Scan(&actor); e != nil {
			t.Fatal(e)
		}
		if _, e = store.Classify(ctx, credprotect.ClassificationRequest{Account: account, To: credprotect.Target{Scope: credprotect.ScopeDirectory, Directory: directory}, Actor: credprotect.ClassificationActor{Type: "operator", ID: actor}, Basis: "cross-consumer admission fixture"}); e != nil {
			t.Fatal(e)
		}
		bounded, cancelLookup := context.WithTimeout(ctx, 10*time.Second)
		defer cancelLookup()
		module, e := exec.CommandContext(bounded, "go", "list", "-m", "-f", "{{.Dir}}", "github.com/Hanalyx/kensa").Output()
		if e != nil {
			t.Fatal(e)
		}
		deps := kensa.ReadDependencies{Process: f.Process, Store: store, KnownHosts: knownhosts.NewStore(f.Pool), HostKeyMode: owssh.ModeTOFU, Policy: f.Policy, RulesDir: filepath.Join(strings.TrimSpace(string(module)), "rules")}
		reads, e := kensa.NewReadCoordinator(deps)
		if e != nil {
			t.Fatal(e)
		}
		scan, _, e := kensa.NewProductionReadFuncs(deps)
		if e != nil {
			t.Fatal(e)
		}
		budget, e := credprotect.NewReadBudget(ctx, time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		defer budget.Close()
		id := uuid.New()
		op, e := reads.BeginWithBudget(ctx, kensa.ReadRequest{ID: id, HostID: f.Host, Kind: kensa.ScanRead, Lease: queue.Lease{JobID: id, Token: uuid.New()}}, budget)
		if op != nil {
			defer op.Close()
		}
		if e != nil {
			t.Fatal(e)
		}
		finished := make(chan error, 1)
		go func() { _, e := kensa.NewExecutor(nil, nil).WithScanFunc(scan).RunRead(ctx, op); finished <- e }()
		defer func() {
			unhold()
			select {
			case <-finished:
			case <-time.After(12 * time.Second):
				t.Error("Kensa fixture did not join")
			}
		}()
		select {
		case <-entered:
		case <-time.After(5 * time.Second):
			t.Fatal("Kensa never reached directory authentication")
		}
		waits := []struct {
			name string
			run  func(context.Context) error
		}{
			{"collector", func(ctx context.Context) error {
				_, e := collector.NewService(f.Pool, nil, nil).WithProtectedReads(store, f.Reads).RunCycle(ctx, f.Host)
				return e
			}},
			{"discovery", func(ctx context.Context) error {
				// Discovery enqueues its follow-up work, which needs a
				// correlation ID; without one it stopped before admission.
				ctx = correlation.Set(ctx, correlation.Generate(correlation.PrefixTest))
				lease, ok, e := discovery.ClaimRun(ctx, f.Pool, f.Host)
				if e != nil {
					return e
				}
				if !ok {
					t.Fatal("discovery claim unavailable")
				}
				_, e = discovery.NewService(f.Pool, nil, nil).WithProtectedReads(store, f.Reads).Discover(ctx, f.Host, lease)
				return e
			}},
			{"liveness", func(ctx context.Context) error {
				// Liveness folds the privilege probe's error into its result,
				// so the probe is wrapped to return the admission outcome.
				probe := sshprivilege.ProtectedProbe(f.Reads)
				probeErr := errors.New("privilege probe never ran")
				wrapped := func(ctx context.Context, origin credprotect.ObservationOrigin, budget *credprotect.ReadBudget, timeout time.Duration) liveness.PrivilegeObservation {
					o := probe(ctx, origin, budget, timeout)
					probeErr = o.Err
					return o
				}
				if e := liveness.NewService(f.Pool, nil, nil).WithProtectedPrivilegeProbe(store, wrapped).ProbeScheduledForTest(ctx, f.Host); e != nil {
					return e
				}
				return probeErr
			}},
		}
		for _, wait := range waits {
			t.Run(wait.name, func(t *testing.T) {
				short, cancel := context.WithTimeout(ctx, 11*time.Second)
				defer cancel()
				start := time.Now()
				werr := wait.run(short)
				if time.Since(start) > 4*time.Second {
					t.Fatal("inventory waiter renewed work while directory slot was held")
				}
				// The waiter must reach admission and be refused because the
				// directory's slot is held, not stop earlier or for another
				// reason.
				var failure *credprotect.AttemptFailure
				if !errors.Is(werr, credprotect.ErrSlotBusy) && !(errors.As(werr, &failure) && failure.Reason == credprotect.FailureSlotBusy) {
					t.Fatalf("inventory waiter ended with %v, want slot_busy from the held directory slot", werr)
				}
				if f.Authentications.Load() != 1 {
					t.Fatal("inventory repeated directory password during active Kensa admission")
				}
			})
		}
		unhold()
		select {
		case e := <-finished:
			// The scan split runs any Kensa command, so the Kensa leg ends on
			// the split's own refusal, not on an unsupported command: the
			// host's sudo asks for a password, the scan fails closed with
			// sudo_password_required after one sudo command, and nothing is
			// written to sudo's stdin (checked below).
			var failure *credprotect.AttemptFailure
			if !errors.Is(e, owssh.ErrSudoPasswordRequired) && !(errors.As(e, &failure) && failure.Reason == credprotect.FailureSudoPasswordRequired) {
				t.Fatalf("Kensa scan on a host whose sudo asks for a password ended with %v, want sudo_password_required", e)
			}
			finished <- e
		case <-time.After(5 * time.Second):
			t.Fatal("Kensa did not join after releasing authentication")
		}
		var held, unsettled int
		if e = f.Pool.QueryRow(ctx, "SELECT count(*) FILTER(WHERE slot_held),count(*) FILTER(WHERE outcome_at IS NULL) FROM credprotect_submissions").Scan(&held, &unsettled); e != nil {
			t.Fatal(e)
		}
		// One connection: the identity probe, then the one sudo command the
		// refusal latches on. Nothing more reaches the host.
		var launched []string
		for len(f.Commands) > 0 {
			launched = append(launched, <-f.Commands)
		}
		if len(launched) != 2 || !strings.Contains(launched[0], "/usr/bin/id") || !strings.HasPrefix(launched[1], "'/usr/bin/sudo' '-n'") {
			t.Fatalf("launched %d commands, want the identity probe and one sudo command", len(launched))
		}
		if held != 0 || unsettled != 0 || f.Authentications.Load() != 1 || f.StdinBytes.Load() != 0 {
			t.Fatalf("shared consumer submissions: held=%d unsettled=%d auth=%d stdin=%d", held, unsettled, f.Authentications.Load(), f.StdinBytes.Load())
		}
	})
}
