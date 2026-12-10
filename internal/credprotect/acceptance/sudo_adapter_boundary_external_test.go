//go:build openwatch_adapter_fixture

package acceptance

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"reflect"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	cp "github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
	gossh "github.com/gliderlabs/ssh"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	cryptossh "golang.org/x/crypto/ssh"
)

type adapterBoundaryProtection struct {
	*cp.Store
	change                    func(*cp.Request)
	beforeReserve             func()
	beforeFence               func(cp.FenceStage)
	afterFence                func(cp.FenceStage)
	settler                   *cp.Store
	beforeSettle              func()
	id                        uuid.UUID
	reserveCalls, settleCalls int
	fences                    []cp.FenceStage
}

func (p *adapterBoundaryProtection) Reserve(ctx context.Context, r cp.Request) (cp.Submission, error) {
	p.reserveCalls++
	if p.beforeReserve != nil {
		p.beforeReserve()
	}
	if p.change != nil {
		p.change(&r)
	}
	sub, err := p.Store.Reserve(ctx, r)
	if err == nil {
		p.id = sub.ID
	}
	return sub, err
}
func (p *adapterBoundaryProtection) Fence(ctx context.Context, id uuid.UUID, stage cp.FenceStage, a cp.PreparedAuthentication) error {
	p.fences = append(p.fences, stage)
	if p.beforeFence != nil {
		p.beforeFence(stage)
	}
	err := p.Store.Fence(ctx, id, stage, a)
	if p.afterFence != nil {
		p.afterFence(stage)
	}
	return err
}
func (p *adapterBoundaryProtection) Settle(ctx context.Context, id uuid.UUID, o cp.Outcome) (cp.Result, error) {
	p.settleCalls++
	if p.beforeSettle != nil {
		p.beforeSettle()
	}
	if p.settler != nil {
		return p.settler.Settle(ctx, id, o)
	}
	return p.Store.Settle(ctx, id, o)
}

type adapterBoundaryProfiles struct {
	real                    owssh.TrustedSudoProfiles
	fixed                   bool
	ref                     cp.SudoProfileReference
	commands, verifications int
}

func (p *adapterBoundaryProfiles) Command(ctx context.Context, i owssh.SudoInvocation) (owssh.CommandProfileEvidence, error) {
	p.commands++
	if p.fixed {
		return owssh.CommandProfileEvidence{Reference: p.ref}, nil
	}
	return p.real.Command(ctx, i)
}
func (p *adapterBoundaryProfiles) Verification(ctx context.Context, v owssh.SudoVerification) (owssh.VerificationProfileEvidence, error) {
	p.verifications++
	if p.fixed {
		return owssh.VerificationProfileEvidence{Reference: p.ref}, nil
	}
	return p.real.Verification(ctx, v)
}

type adapterBoundaryPeer struct {
	sessions, execs, lines atomic.Int32
	mode                   string
	hostKey                cryptossh.PublicKey
	afterPassword          atomic.Pointer[func()]
	expected               []byte
	errors                 chan error
	mu                     sync.Mutex
	commands               []string
	handlers               sync.WaitGroup
}
type adapterBoundary struct {
	f            cp.SudoAdapterFixture
	peer         *adapterBoundaryPeer
	client       *cryptossh.Client
	protection   *adapterBoundaryProtection
	profiles     *adapterBoundaryProfiles
	session      *owssh.SudoCommandSession
	verification owssh.SudoVerification
	descriptor   cp.SudoDescriptor
}

func adapterCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	return ctx
}
func newAdapterBoundary(t *testing.T, mode string) *adapterBoundary {
	t.Helper()
	ctx := adapterCtx(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	host, text, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(text)
	if err != nil {
		t.Fatal(err)
	}
	f := cp.NewSudoAdapterFixture(t, host, port)
	material, err := f.Authentication.TransportCredential()
	if err != nil {
		t.Fatal(err)
	}
	peer := &adapterBoundaryPeer{mode: mode, expected: []byte(material.Password + "\n"), errors: make(chan error, 4)}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := cryptossh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	peer.hostKey = signer.PublicKey()
	server := &gossh.Server{HostSigners: []gossh.Signer{signer}, PasswordHandler: func(gossh.Context, string) bool { return true }, ChannelHandlers: map[string]gossh.ChannelHandler{
		"session": func(srv *gossh.Server, conn *cryptossh.ServerConn, ch cryptossh.NewChannel, ctx gossh.Context) {
			peer.sessions.Add(1)
			gossh.DefaultSessionHandler(srv, conn, ch, ctx)
		},
	}, Handler: func(remote gossh.Session) {
		peer.handlers.Add(1)
		defer peer.handlers.Done()
		peer.execs.Add(1)
		peer.mu.Lock()
		peer.commands = append(peer.commands, remote.RawCommand())
		peer.mu.Unlock()
		if peer.mode == "nopass" {
			_ = remote.Exit(0)
			return
		}
		prompt := regexp.MustCompile(`OWPROMPT-[0-9a-f]{32}:`).FindString(remote.RawCommand())
		if prompt == "" {
			if peer.mode == "mixed" {
				_ = remote.Exit(0)
				return
			}
			peer.errors <- errors.New("adapter peer missing prompt")
			_ = remote.Exit(1)
			return
		}
		_, _ = io.WriteString(remote.Stderr(), prompt)
		data, _ := io.ReadAll(remote)
		if len(data) > 0 {
			for _, b := range data {
				if b == '\n' {
					peer.lines.Add(1)
				}
			}
			if !bytes.Equal(data, peer.expected) {
				peer.errors <- errors.New("adapter peer password payload mismatch")
			}
		}
		if hook := peer.afterPassword.Load(); hook != nil {
			(*hook)()
		}
		switch peer.mode {
		case "lost-status":
			_, _ = io.WriteString(remote, "partial")
			_ = remote.Close()
			<-remote.Context().Done()
		case "signal":
			payload := cryptossh.Marshal(struct {
				Signal            string
				Core              bool
				Message, Language string
			}{"TERM", false, "fixture termination", ""})
			_, _ = remote.SendRequest("exit-signal", false, payload)
			_ = remote.Close()
		case "numeric143":
			_ = remote.Exit(143)
		default:
			_, _ = io.WriteString(remote, "fixture output")
			_ = remote.Exit(0)
		}
	}}
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	client, err := cryptossh.Dial("tcp", listener.Addr().String(), &cryptossh.ClientConfig{User: f.Account.Username(), Auth: []cryptossh.AuthMethod{cryptossh.Password("transport-only-fixture")}, HostKeyCallback: cryptossh.FixedHostKey(signer.PublicKey()), Timeout: 5 * time.Second})
	if err != nil {
		_ = server.Close()
		_ = listener.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close(); _ = server.Close(); _ = listener.Close(); <-done; peer.handlers.Wait() })
	protection := &adapterBoundaryProtection{Store: f.Store}
	profiles := &adapterBoundaryProfiles{real: owssh.NewStoredSudoProfiles(f.Store)}
	session, err := owssh.NewSudoSession(ctx, client, f.Account, owssh.SudoSessionDependencies{Protection: protection, Owner: f.Owner, Profiles: profiles})
	if err != nil {
		t.Fatal(err)
	}
	v, err := session.ResolveVerification(ctx, adapterLimits())
	if err != nil {
		t.Fatal(err)
	}
	d, err := owssh.DescribeSudoVerification(v)
	if err != nil {
		t.Fatal(err)
	}
	return &adapterBoundary{f, peer, client, protection, profiles, session, v, d}
}
func adapterLimits() owssh.ExecutionLimits {
	return owssh.ExecutionLimits{TimeoutMillis: 5000, StdoutBytes: 4096, StderrBytes: 4096}
}
func (a *adapterBoundary) fixedReference(ref cp.SudoProfileReference) {
	a.profiles.fixed = true
	a.profiles.ref = ref
}
func adapterWantSnapshot(t *testing.T, a *adapterBoundary, before map[string][32]byte) {
	t.Helper()
	if !reflect.DeepEqual(a.f.Snapshot(), before) {
		t.Fatal("adapter refusal changed stored state")
	}
}
func adapterWantNoLaunch(t *testing.T, a *adapterBoundary) {
	t.Helper()
	if a.peer.sessions.Load() != 0 || a.peer.execs.Load() != 0 || a.peer.lines.Load() != 0 {
		t.Fatal("adapter refusal opened a session or sent a password")
	}
}
func adapterWantPeer(t *testing.T, a *adapterBoundary) {
	t.Helper()
	select {
	case err := <-a.peer.errors:
		t.Fatal(err)
	default:
	}
}
func adapterWantClosed(t *testing.T, a *adapterBoundary) {
	t.Helper()
	done := make(chan error, 1)
	go func() { _, _, err := a.client.SendRequest("adapter-keepalive", true, nil); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("adapter failure left owned connection reusable")
		}
	case <-time.After(2 * time.Second):
		_ = a.client.Close()
		t.Fatal("adapter failure did not close owned connection")
	}
}
func adapterWantRecorded(t *testing.T, a *adapterBoundary, id uuid.UUID, kind cp.Kind, purpose cp.SudoPurpose, outcome cp.Outcome) {
	t.Helper()
	var valid bool
	err := a.f.Pool.QueryRow(adapterCtx(t), `SELECT s.kind=$2 AND s.stage='sudo' AND s.outcome=$4 AND s.outcome_by='owner' AND NOT s.slot_held AND s.ended_reason='owner' AND b.purpose=$3 AND p.purpose=b.purpose AND b.invocation_digest=p.invocation_digest AND b.exact_login=s.bound_login AND b.host_revision=s.bound_host_revision FROM credprotect_submissions s JOIN credprotect_sudo_submission_bindings b ON b.submission_id=s.id JOIN credprotect_sudo_profiles p ON p.id=b.profile_id WHERE s.id=$1`, id, string(kind), string(purpose), string(outcome)).Scan(&valid)
	if err != nil || !valid {
		t.Fatal("adapter lost durable kind, purpose, target, outcome or release", err)
	}
}

// @spec system-ssh-connectivity
// @ac AC-55
func TestDurableAdapterDescriptorMatrix(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-55", func(t *testing.T) {
		for _, field := range []string{"purpose", "host", "account", "format", "digest", "mode", "target"} {
			t.Run(field, func(t *testing.T) {
				a := newAdapterBoundary(t, "normal")
				ref := a.f.Issue(a.descriptor)
				a.fixedReference(ref)
				a.protection.change = func(r *cp.Request) {
					b := *r.Sudo
					switch field {
					case "purpose":
						b.Descriptor.Purpose = cp.SudoCommand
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
				calls := a.f.ValidationCalls()
				r, err := a.session.Verify(adapterCtx(t), a.verification, a.f.Authentication)
				if err == nil || r.Attempt.Reserved || r.PasswordSent || a.protection.reserveCalls != 1 {
					t.Fatal("descriptor substitution admitted", field, err)
				}
				adapterWantNoLaunch(t, a)
				adapterWantSnapshot(t, a, before)
				if a.f.ValidationCalls() != calls {
					t.Fatal("admission revalidated an artifact")
				}
			})
		}
	})
}

// @spec system-ssh-connectivity
// @ac AC-55
// @ac AC-57
func TestDurableAdapterReferenceMatrix(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-55", func(t *testing.T) { adapterReferenceCases(t) })
	t.Run("system-ssh-connectivity/AC-57", func(t *testing.T) { adapterReferenceCases(t) })
}
func adapterReferenceCases(t *testing.T) {
	t.Helper()
	for _, kind := range []string{"exact", "zero", "foreign-store", "other-account", "other-digest", "command-purpose", "source", "account-epoch", "policy-epoch"} {
		t.Run(kind, func(t *testing.T) {
			a := newAdapterBoundary(t, "normal")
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
			case "command-purpose":
				d := a.descriptor
				d.Purpose = cp.SudoCommand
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
			r, err := a.session.Verify(adapterCtx(t), a.verification, a.f.Authentication)
			if kind == "exact" {
				if err != nil || !r.Attempt.Reserved || !r.PasswordSent || !r.Complete || r.ExitStatus == nil || *r.ExitStatus != 0 || a.peer.sessions.Load() != 1 || a.peer.execs.Load() != 1 || a.peer.lines.Load() != 1 {
					t.Fatal("exact durable verification refused", err)
				}
				adapterWantRecorded(t, a, r.Attempt.Submission, cp.KindVerification, cp.SudoVerify, cp.OutcomeVerified)
				if a.profiles.commands != 0 || a.profiles.verifications != 1 || !reflect.DeepEqual(a.protection.fences, []cp.FenceStage{cp.FenceSudoLaunch, cp.FenceSudoPrompt}) {
					t.Fatal("dedicated verification lost its exact route")
				}
			} else {
				if err == nil || r.Attempt.Reserved || r.PasswordSent {
					t.Fatal("reference substitution admitted", kind, err)
				}
				adapterWantNoLaunch(t, a)
				adapterWantSnapshot(t, a, before)
			}
			if a.f.ValidationCalls() != calls {
				t.Fatal("reference lookup reran artifact validation")
			}
			adapterWantPeer(t, a)
		})
	}
}

type adapterResult struct {
	attempt        owssh.ProtectedResult
	sent, complete bool
	status         *int
	execution      owssh.ExecutionEvidence
}
type adapterRun func(context.Context) (adapterResult, error)

func adapterVerifyRun(a *adapterBoundary) adapterRun {
	return func(ctx context.Context) (adapterResult, error) {
		r, err := a.session.Verify(ctx, a.verification, a.f.Authentication)
		return adapterResult{r.Attempt, r.PasswordSent, r.Complete, r.ExitStatus, ""}, err
	}
}
func adapterInvalidationCase(t *testing.T, a *adapterBoundary, ref cp.SudoProfileReference, run adapterRun, point, action string, kind cp.Kind, purpose cp.SudoPurpose) {
	t.Helper()
	update := func() {
		if action == "revoke" {
			if err := a.f.Revoke(ref); err != nil {
				t.Fatal(err)
			}
		} else {
			a.f.Expire()
		}
	}
	if point == "lookup" {
		a.protection.beforeReserve = update
	} else {
		a.protection.beforeFence = func(stage cp.FenceStage) {
			if point == "launch" && stage == cp.FenceSudoLaunch || point == "prompt" && stage == cp.FenceSudoPrompt {
				update()
			}
		}
	}
	calls := a.f.ValidationCalls()
	r, err := run(adapterCtx(t))
	if err == nil || r.sent || a.peer.lines.Load() != 0 {
		t.Fatal("invalidated adapter profile transmitted", err)
	}
	if point == "lookup" {
		if r.attempt.Reserved || a.protection.settleCalls != 0 {
			t.Fatal("lookup invalidation reserved or settled")
		}
		adapterWantNoLaunch(t, a)
	} else {
		outcome := cp.OutcomeNotSubmitted
		if point == "prompt" {
			outcome = cp.OutcomeUnknown
			if a.peer.sessions.Load() != 1 || a.peer.execs.Load() != 1 {
				t.Fatal("prompt case did not launch")
			}
		} else {
			adapterWantNoLaunch(t, a)
		}
		if !r.attempt.Reserved || r.attempt.Outcome != outcome || a.protection.settleCalls != 1 {
			t.Fatal("invalidation lost recorded uncertainty", r.attempt.Outcome)
		}
		adapterWantRecorded(t, a, r.attempt.Submission, kind, purpose, outcome)
		var restrictions int
		if err := a.f.Pool.QueryRow(adapterCtx(t), `SELECT count(*) FROM credprotect_restrictions WHERE submission_id=$1 AND kind='block'`, r.attempt.Submission).Scan(&restrictions); err != nil {
			t.Fatal(err)
		}
		if (point == "prompt") != (restrictions == 1) {
			t.Fatal("invalidation changed wrong protection state")
		}
		before := a.f.Snapshot()
		result, err := a.f.Store.Settle(adapterCtx(t), r.attempt.Submission, outcome)
		if err != nil || !result.Duplicate {
			t.Fatal("stored-target duplicate failed", err)
		}
		adapterWantSnapshot(t, a, before)
	}
	if a.f.ValidationCalls() != calls {
		t.Fatal("fence retried artifact validation")
	}
	adapterWantPeer(t, a)
}

// @spec system-ssh-connectivity
// @ac AC-56
func TestDurableAdapterInvalidationMatrix(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-56", func(t *testing.T) {
		for _, point := range []string{"lookup", "launch", "prompt"} {
			for _, action := range []string{"revoke", "expire"} {
				t.Run(point+"/"+action, func(t *testing.T) {
					a := newAdapterBoundary(t, "normal")
					ref := a.f.Issue(a.descriptor)
					adapterInvalidationCase(t, a, ref, adapterVerifyRun(a), point, action, cp.KindVerification, cp.SudoVerify)
				})
			}
		}
	})
}

func adapterRecordingCase(t *testing.T, a *adapterBoundary, run adapterRun, fault string) {
	t.Helper()
	var before map[string][32]byte
	a.protection.beforeSettle = func() { before = a.f.Snapshot() }
	switch fault {
	case "rollback":
		a.protection.settler = a.f.CommitFault(false)
	case "lost-ack":
		a.protection.settler = a.f.CommitFault(true)
	case "write":
		if _, err := a.f.Pool.Exec(adapterCtx(t), `CREATE FUNCTION adapter_settle_fault() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'adapter recording fault'; END $$; CREATE TRIGGER aa_adapter_settle_fault BEFORE UPDATE ON credprotect_submissions FOR EACH ROW WHEN (NEW.outcome IS DISTINCT FROM OLD.outcome) EXECUTE FUNCTION adapter_settle_fault()`); err != nil {
			t.Fatal(err)
		}
	}
	r, err := run(adapterCtx(t))
	if !errors.Is(err, owssh.ErrNotRecorded) || !r.sent || a.peer.execs.Load() != 1 || a.peer.sessions.Load() != 1 || a.peer.lines.Load() != 1 || a.protection.settleCalls != 1 {
		t.Fatal("recording fault did not preserve single transmission", err)
	}
	adapterWantClosed(t, a)
	if fault != "lost-ack" {
		adapterWantSnapshot(t, a, before)
	} else {
		var recorded bool
		if err := a.f.Pool.QueryRow(adapterCtx(t), `SELECT outcome IS NOT NULL AND NOT slot_held FROM credprotect_submissions WHERE id=$1`, r.attempt.Submission).Scan(&recorded); err != nil || !recorded {
			t.Fatal("lost acknowledgment control did not commit", err)
		}
	}
	if fault == "write" {
		if _, err := a.f.Pool.Exec(adapterCtx(t), `DROP TRIGGER aa_adapter_settle_fault ON credprotect_submissions`); err != nil {
			t.Fatal(err)
		}
	}
	result, err := a.f.Store.Settle(adapterCtx(t), r.attempt.Submission, r.attempt.Outcome)
	if err != nil || result.Duplicate != (fault == "lost-ack") {
		t.Fatal("settlement-only retry failed", err)
	}
	after := a.f.Snapshot()
	if result, err := a.f.Store.Settle(adapterCtx(t), r.attempt.Submission, r.attempt.Outcome); err != nil || !result.Duplicate {
		t.Fatal("retry not idempotent", err)
	}
	adapterWantSnapshot(t, a, after)
	if a.peer.execs.Load() != 1 || a.peer.lines.Load() != 1 {
		t.Fatal("settlement retry replayed transport")
	}
	adapterWantPeer(t, a)
}

// @spec system-ssh-connectivity
// @ac AC-56
func TestDurableAdapterRecordingFailures(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-56", func(t *testing.T) {
		for _, fault := range []string{"write", "rollback", "lost-ack"} {
			t.Run(fault, func(t *testing.T) {
				a := newAdapterBoundary(t, "normal")
				a.f.Issue(a.descriptor)
				adapterRecordingCase(t, a, adapterVerifyRun(a), fault)
			})
		}
	})
}

type adapterCountDB struct {
	cp.TxBeginner
	begins atomic.Int32
}

func (d *adapterCountDB) Begin(ctx context.Context) (pgx.Tx, error) {
	d.begins.Add(1)
	return d.TxBeginner.Begin(ctx)
}

// @spec system-ssh-connectivity
// @ac AC-57
func TestDurableAdapterDatabaseBoundary(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-57", func(t *testing.T) {
		a := newAdapterBoundary(t, "normal")
		pool := cp.AdapterOneConnection(t, a.f)
		counter := &adapterCountDB{TxBeginner: pool}
		a.f.UseDatabase(counter)
		a.f.UseDatabaseTime()
		a.f.Issue(a.descriptor)
		a.f.Expire()
		calls := a.f.ValidationCalls()
		var beforeFence int32
		a.protection.beforeFence = func(cp.FenceStage) { beforeFence = counter.begins.Load() }
		a.protection.afterFence = func(cp.FenceStage) {
			if counter.begins.Load()-beforeFence != 1 {
				t.Fatal("Fence opened more than one transaction")
			}
		}
		ref, err := a.f.Store.ResolveSudoProfile(adapterCtx(t), a.f.Account, a.descriptor)
		if err != nil || ref == (cp.SudoProfileReference{}) {
			t.Fatal("lookup used the local test clock", err)
		}
		r, err := a.session.Verify(adapterCtx(t), a.verification, a.f.Authentication)
		if err != nil || !r.PasswordSent || a.peer.lines.Load() != 1 {
			t.Fatal("one-connection database-time path refused", err)
		}
		if len(a.protection.fences) != 2 || a.f.ValidationCalls() != calls || counter.begins.Load() < 4 {
			t.Fatal("database boundary control missed fences or repeated validation")
		}
		adapterWantRecorded(t, a, r.Attempt.Submission, cp.KindVerification, cp.SudoVerify, cp.OutcomeVerified)
		adapterWantPeer(t, a)
	})
}

// @spec system-ssh-connectivity
// @ac AC-57
func TestDurableAdapterCleanupResults(t *testing.T) {
	t.Run("system-ssh-connectivity/AC-57", func(t *testing.T) {
		for _, mode := range []string{"lost-status", "signal", "numeric143"} {
			t.Run(mode, func(t *testing.T) {
				a := newAdapterBoundary(t, mode)
				a.f.Issue(a.descriptor)
				r, err := a.session.Verify(adapterCtx(t), a.verification, a.f.Authentication)
				if err == nil || !r.PasswordSent || a.peer.execs.Load() != 1 || a.peer.lines.Load() != 1 {
					t.Fatal("cleanup case missed transmission", err)
				}
				if mode == "numeric143" {
					if !r.Complete || r.ExitStatus == nil || *r.ExitStatus != 143 {
						t.Fatal("numeric status lost")
					}
				} else {
					if r.Complete || r.ExitStatus != nil {
						t.Fatal("unreceived numeric status invented")
					}
					adapterWantClosed(t, a)
				}
				if mode == "signal" {
					var signal *cryptossh.ExitError
					if !errors.As(err, &signal) || signal.Signal() != "TERM" {
						t.Fatal("typed signal lost", err)
					}
				}
				outcome := cp.OutcomeUnknown
				if mode == "numeric143" {
					outcome = cp.OutcomeUnsuccessful
				}
				adapterWantRecorded(t, a, r.Attempt.Submission, cp.KindVerification, cp.SudoVerify, outcome)
				adapterWantPeer(t, a)
			})
		}
	})
}
