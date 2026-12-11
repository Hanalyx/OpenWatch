package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/intelligence/probe"
	"github.com/google/uuid"
	cryptossh "golang.org/x/crypto/ssh"
)

// NewSudoSession checks account and connection without opening a command channel.
// SudoCommandSession preserves the existing legacy SudoSession interface name.
func NewSudoSession(ctx context.Context, client *cryptossh.Client, account credprotect.AccountSnapshot, deps SudoSessionDependencies) (*SudoCommandSession, error) {
	if client == nil || deps.Protection == nil || deps.Owner.Registration == uuid.Nil || deps.Owner.Machine == "" || deps.Owner.BootID == "" || deps.Owner.PIDNamespace == "" || deps.Owner.PID <= 0 || deps.Owner.Start == "" {
		return nil, ErrInvalidInvocation
	}
	catalog, err := productionCatalog()
	if err != nil {
		return nil, err
	}
	s := &SudoCommandSession{client: client, account: account, deps: deps, catalog: catalog}
	if err = s.checkAccount(ctx); err != nil {
		return nil, err
	}
	return s, nil
}
func (s *SudoCommandSession) checkAccount(ctx context.Context) error {
	if s == nil || s.client == nil || s.deps.Protection == nil {
		return ErrInvalidInvocation
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := s.deps.Protection.CheckAccount(ctx, s.account); err != nil {
		return sudoAdmissionError(err)
	}
	host, p, err := net.SplitHostPort(s.client.RemoteAddr().String())
	ip, ipErr := netip.ParseAddr(host)
	port, pErr := strconv.Atoi(p)
	wantIP, wantPort := s.account.Endpoint()
	if err != nil || ipErr != nil || pErr != nil || ip.Unmap() != wantIP || port != int(wantPort) || s.client.User() != s.account.Username() {
		return fmt.Errorf("%w: %w", ErrProtected, credprotect.ErrAccountSnapshotChanged)
	}
	return nil
}
func entryData(account credprotect.AccountSnapshot, e catalogEntry, mode CommandMode, l ExecutionLimits) (invocationData, error) {
	if !validExecutionLimits(l) || l.TimeoutMillis > e.max.TimeoutMillis || l.StdoutBytes > e.max.StdoutBytes || l.StderrBytes > e.max.StderrBytes {
		return invocationData{}, ErrInvalidInvocation
	}
	purpose, modeText, stdin, nonce := "command", string(mode), "eof/v1", "none"
	flags := []string{"-n", "-u", "root", "--"}
	if e.verification {
		purpose = "verification"
		modeText = "verify-password"
	} else if !slices.Contains(e.modes, mode) {
		return invocationData{}, ErrUnsupportedInvocation
	}
	if mode == CommandPassword || e.verification {
		stdin = "one-password-line-then-eof/v1"
		nonce = "hex128-lower/v1"
		flags = []string{"-k", "-S", "-p", "@prompt", "-u", "root", "--"}
	}
	if e.verification {
		flags[len(flags)-1] = "-v"
	}
	wrapperID, shell, wrapper, script0 := "", "", "", ""
	if e.form == "shell" {
		wrapperID = "marker-argv/v1"
		shell = "/bin/sh"
		wrapper = invocationWrapper
		script0 = "ow-command"
		nonce = "hex128-lower/v1"
	}
	ip, port := account.Endpoint()
	d := invocationData{text: [29]string{purpose, e.manifest, e.version, e.id, e.pin, e.consumer, e.operation, e.exit, account.HostID().String(), account.Username(), "root", ip.Unmap().String(), modeText, e.form, "/usr/bin/sudo", "sudo-argv/v1", "posix-single-quote/v1", "posix-sh-exec/v1", "inherit-login-env/v1", "login-home/v1", "no-pty/v1", stdin, nonce, e.executable, wrapperID, shell, wrapper, e.script, script0}, flags: flags, args: slices.Clone(e.args), port: uint32(port), limits: l}
	if _, err := canonicalInvocation(d); err != nil {
		return invocationData{}, err
	}
	return d, nil
}
func (s *SudoCommandSession) resolve(e catalogEntry, mode CommandMode, l ExecutionLimits) (SudoInvocation, error) {
	d, err := entryData(s.account, e, mode, l)
	if err != nil {
		return SudoInvocation{}, err
	}
	return SudoInvocation{data: &d, session: s, catalog: s.catalog, seal: invocationDigest(d)}, nil
}

// ResolveCommand accepts only exact assertions about a compiled entry.
func (s *SudoCommandSession) ResolveCommand(ctx context.Context, selection ManifestSelection, mode CommandMode, l ExecutionLimits) (SudoInvocation, error) {
	if err := s.checkAccount(ctx); err != nil {
		return SudoInvocation{}, err
	}
	e, err := s.catalog.lookup(selection)
	if err != nil {
		return SudoInvocation{}, err
	}
	return s.resolve(e, mode, l)
}

// ResolveVerification selects the sole built-in fresh check.
func (s *SudoCommandSession) ResolveVerification(ctx context.Context, l ExecutionLimits) (SudoVerification, error) {
	if err := s.checkAccount(ctx); err != nil {
		return SudoVerification{}, err
	}
	for _, e := range s.catalog.entries {
		if e.verification {
			i, err := s.resolve(e, CommandPassword, l)
			return SudoVerification{invocation: i}, err
		}
	}
	return SudoVerification{}, ErrManifest
}

// Digest returns stable checked command identity without a nonce.
func (i SudoInvocation) Digest() [32]byte {
	if i.data == nil {
		return [32]byte{}
	}
	return invocationDigest(*i.data)
}

// Digest returns stable identity for the dedicated verification.
func (v SudoVerification) Digest() [32]byte { return v.invocation.Digest() }
func (s *SudoCommandSession) checkInvocation(i SudoInvocation, verify bool) error {
	if s == nil || i.data == nil || i.session != s || i.catalog != s.catalog || s.catalog == nil || i.seal != i.Digest() {
		return ErrInvalidInvocation
	}
	d := i.data
	e, ok := s.catalog.entries[[4]string{d.text[1], d.text[2], d.text[3], d.text[4]}]
	if !ok || e.verification != verify || (d.text[0] == "verification") != verify {
		return ErrManifest
	}
	mode := CommandMode(d.text[12])
	if verify {
		mode = CommandPassword
	}
	expected, err := entryData(s.account, e, mode, d.limits)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(*d, expected) {
		return ErrManifest
	}
	return nil
}
func (s *SudoCommandSession) profile(ctx context.Context, i SudoInvocation, verify bool) (credprotect.SudoAdmission, error) {
	var admission credprotect.SudoAdmission
	if s.deps.Profiles == nil {
		return admission, ErrSudoProfile
	}
	var err error
	if verify {
		var p VerificationProfileEvidence
		p, err = s.deps.Profiles.Verification(ctx, SudoVerification{invocation: i})
		admission.Reference = p.Reference
		admission.Descriptor, _ = DescribeSudoVerification(SudoVerification{invocation: i})
	} else {
		var p CommandProfileEvidence
		p, err = s.deps.Profiles.Command(ctx, i)
		admission.Reference = p.Reference
		admission.Descriptor, _ = DescribeSudoInvocation(i)
	}
	if err != nil {
		return admission, fmt.Errorf("%w: %w", ErrSudoProfile, err)
	}
	return admission, nil
}

// Run never reserves a verification allowance or switches command mode.
func (s *SudoCommandSession) Run(ctx context.Context, i SudoInvocation, password credprotect.PreparedAuthentication) (SudoExecutionResult, error) {
	return s.execute(ctx, i, password, false)
}

// Verify runs only the built-in fresh password check.
func (s *SudoCommandSession) Verify(ctx context.Context, v SudoVerification, password credprotect.PreparedAuthentication) (SudoVerificationResult, error) {
	r, err := s.execute(ctx, v.invocation, password, true)
	return SudoVerificationResult{InvocationDigest: r.InvocationDigest, Execution: r.Execution, Stdout: r.Stdout, Stderr: r.Stderr, ExitStatus: r.ExitStatus, Complete: r.Complete, PromptSeen: r.PromptSeen, PasswordSent: r.PasswordSent, Attempt: r.Attempt}, err
}
func (s *SudoCommandSession) execute(ctx context.Context, i SudoInvocation, password credprotect.PreparedAuthentication, verify bool) (SudoExecutionResult, error) {
	if err := s.checkInvocation(i, verify); err != nil {
		return SudoExecutionResult{Execution: ExecutionNotStarted}, err
	}
	timeout, err := executionTimeout(i.data.limits.TimeoutMillis)
	if err != nil {
		return SudoExecutionResult{Execution: ExecutionNotStarted}, err
	}
	bounded, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return s.executeContexts(bounded, bounded, i, password, verify, nil)
}

func (s *SudoCommandSession) executeOwned(ctx context.Context, i SudoInvocation, password credprotect.PreparedAuthentication, verify bool, w credprotect.AdmissionWindow) (SudoExecutionResult, error) {
	admit, stop, e := w.AdmissionContext(ctx)
	if e != nil {
		return SudoExecutionResult{Execution: ExecutionNotStarted}, e
	}
	defer stop()
	work, done, e := w.WorkContext(ctx)
	if e != nil {
		return SudoExecutionResult{Execution: ExecutionNotStarted}, e
	}
	defer done()
	return s.executeContexts(admit, work, i, password, verify, &w)
}

func (s *SudoCommandSession) executeContexts(admissionCtx, workCtx context.Context, i SudoInvocation, password credprotect.PreparedAuthentication, verify bool, window *credprotect.AdmissionWindow) (SudoExecutionResult, error) {
	result := SudoExecutionResult{Execution: ExecutionNotStarted}
	if err := s.checkInvocation(i, verify); err != nil {
		return result, err
	}
	result.InvocationDigest = i.Digest()
	if !s.busy.CompareAndSwap(false, true) {
		return result, ErrInvalidInvocation
	}
	defer s.busy.Store(false)
	if err := s.checkAccount(admissionCtx); err != nil {
		return result, err
	}
	passwordMode := i.data.text[12] != "cached"
	if !passwordMode && password != (credprotect.PreparedAuthentication{}) {
		return result, ErrInvalidInvocation
	}
	var material string
	if passwordMode {
		if password.Kind() != credprotect.SecretPassword {
			return result, ErrInvalidInvocation
		}
		if password.Account() != s.account {
			return result, fmt.Errorf("%w: %w", ErrProtected, credprotect.ErrAccountSnapshotChanged)
		}
		c, err := password.TransportCredential()
		if err != nil {
			return result, err
		}
		material = c.Password
		if material == "" || len(material) > 16384 || strings.ContainsAny(material, "\r\n\x00") {
			return result, ErrInvalidInvocation
		}
	}
	timeout, timeoutErr := executionTimeout(i.data.limits.TimeoutMillis)
	if timeoutErr != nil {
		return result, timeoutErr
	}
	var profile credprotect.SudoAdmission
	var err error
	if passwordMode {
		profile, err = s.profile(admissionCtx, i, verify)
		if err != nil {
			return result, err
		}
	}
	var sub credprotect.Submission
	if passwordMode {
		kind := credprotect.KindOrdinary
		if verify {
			kind = credprotect.KindVerification
		}
		sub, err = s.deps.Protection.Reserve(admissionCtx, credprotect.Request{Authentication: password, Kind: kind, Stage: "sudo", Owner: s.deps.Owner, TTL: timeout + DefaultReservationMargin, Sudo: &profile})
		if err != nil {
			return result, sudoAdmissionError(err)
		}
		result.Attempt = ProtectedResult{Reserved: true, Submission: sub.ID, Kind: sub.Kind}
	}
	ctx, cancel := context.WithCancel(workCtx)
	if mutationLaunchClock(workCtx) && !sub.Deadline.IsZero() {
		cancel()
		ctx, cancel = context.WithDeadline(workCtx, sub.Deadline)
	} else if !mutationLaunchClock(workCtx) {
		cancel()
		ctx, cancel = context.WithTimeout(workCtx, timeout)
	}
	defer cancel()
	fence := func(stage credprotect.FenceStage) error {
		if err := s.deps.Protection.Fence(ctx, sub.ID, stage, password); err != nil {
			return sudoAdmissionError(err)
		}
		return nil
	}
	x := &sudoExchange{exit: -1, verifiedOnly: verify}
	if window != nil {
		err = window.CheckStart(ctx)
	}
	if passwordMode && err == nil {
		err = fence(credprotect.FenceSudoLaunch)
	}
	if err == nil {
		x, err = invocationExecWithSecretContext(ctx, s.client, *i.data, passwordMode, verify, window, func(secretCtx context.Context) (string, error) {
			if err := s.deps.Protection.Fence(secretCtx, sub.ID, credprotect.FenceSudoPrompt, password); err != nil {
				return "", sudoAdmissionError(err)
			}
			return material, nil
		})
	}
	result.Stdout = x.out.data
	result.Stderr = x.prompt.capture.data
	result.Complete = x.complete
	result.PasswordSent = x.prompt.submitted
	result.PromptSeen = x.prompt.count > 0
	if x.exit >= 0 {
		status := x.exit
		result.ExitStatus = &status
	}
	if x.invoked {
		result.Execution = ExecutionNotEstablished
		if x.complete && (x.exit == 0 || x.started()) {
			result.Execution = ExecutionEstablished
		}
	}
	if passwordMode {
		outcome := x.outcome()
		if x.complete && x.prompt.submitted && x.exit == 0 {
			outcome = credprotect.OutcomeVerified
		}
		result.Attempt.Outcome = outcome
		if result.PasswordSent {
			result.Attempt.Method = "sudo"
		}
		runErr := err
		recorded := false
		err = recordOwned(ctx, func(settleCtx context.Context) error {
			recorded = true
			var settleErr error
			result.Attempt.Settled, settleErr = s.settleInvocation(settleCtx, sub.ID, outcome, runErr)
			return settleErr
		})
		if err != nil && !errors.Is(err, ErrNotRecorded) && !recorded {
			err = errors.Join(ErrNotRecorded, err, runErr)
		}
		if window != nil && errors.Is(err, ErrNotRecorded) && runErr != nil {
			err = errors.Join(err, runErr)
		}
	}
	if errors.Is(err, ErrNotRecorded) {
		return result, err
	}
	if result.Execution == ExecutionEstablished {
		return result, nil
	}
	if !x.invoked {
		return result, err
	}
	if !passwordMode {
		if refused := cachedSudoRefusal(x, cannotExitOne(i.data)); refused != nil {
			return result, errors.Join(ErrExecutionNotEstablished, refused, err)
		}
	}
	return result, errors.Join(ErrExecutionNotEstablished, err)
}

// cachedSudoRefusal names a completed cached exchange that sudo refused
// before the command ran. Exit 1 without the start marker is sudo's own
// refusal; its C-locale text says a password is required. Without a marker
// (direct form) only that text can tell sudo from the command, so a direct
// exit 1 without it stays unnamed, unless the command cannot exit 1 itself
// (cannotExit1). The result is a fixed sentinel: host stderr is matched,
// never carried.
func cachedSudoRefusal(x *sudoExchange, cannotExit1 bool) error {
	if !x.complete || x.exit != 1 || x.started() {
		return nil
	}
	if probe.SudoPasswordRequired(x.prompt.capture.data) {
		return ErrSudoPasswordRequired
	}
	if x.marker != "" || cannotExit1 {
		return ErrSudoRefused
	}
	return nil
}

// cannotExitOne reports a direct-form /usr/bin/true with no arguments, the
// liveness privilege probe: true exits 0, so its exit 1 is sudo's.
func cannotExitOne(d *invocationData) bool {
	return d != nil && d.text[13] == "direct" && d.text[23] == "/usr/bin/true" && len(d.args) == 0
}
func (s *SudoCommandSession) settleInvocation(ctx context.Context, id uuid.UUID, outcome credprotect.Outcome, runErr error) (credprotect.Result, error) {
	r, err := s.deps.Protection.Settle(ctx, id, outcome)
	if err != nil {
		_ = s.client.Close()
		return r, fmt.Errorf("%w: %w", ErrNotRecorded, err)
	}
	return r, runErr
}

func sudoAdmissionError(err error) error {
	if errors.Is(err, credprotect.ErrSudoProfileUnavailable) || errors.Is(err, credprotect.ErrSudoProfileStale) || errors.Is(err, credprotect.ErrSudoEvidenceUnavailable) {
		return fmt.Errorf("%w: %w: %w", ErrProtected, ErrSudoProfile, err)
	}
	return fmt.Errorf("%w: %w", ErrProtected, err)
}
