package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	cryptossh "golang.org/x/crypto/ssh"
)

// ProtectedClient owns all use of one connection. It exposes no raw sessions,
// stdin or callbacks and starts no background lifecycle component.
type ProtectedClient struct {
	budget  ownedBudget
	raw     *cryptossh.Client
	account credprotect.AccountSnapshot
	deps    ProtectedDependencies
	use     ConnectionUse
	// scanRead admits RunScanRead. Only ConnectInventory sets it, for a
	// kensa_scan origin with General use and a read budget.
	scanRead  bool
	sudo      *SudoCommandSession
	plain     *plainCatalog
	lease     chan struct{}
	done      chan struct{}
	closed    atomic.Bool
	closeOnce sync.Once
	closeErr  error
}

func newProtectedClient(ctx context.Context, raw *cryptossh.Client, a credprotect.AccountSnapshot, d ProtectedDependencies, use ConnectionUse) (*ProtectedClient, error) {
	if raw == nil || !validProtectedDependencies(d) || (use != General && use != Liveness) {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, credprotect.ErrInvalid
	}
	s, e := NewSudoSession(ctx, raw, a, SudoSessionDependencies{Protection: d.Store, Owner: d.Owner, Profiles: NewStoredSudoProfiles(d.Store)})
	if e != nil {
		_ = raw.Close()
		return nil, e
	}
	plain, e := productionPlainCatalog()
	if e != nil {
		_ = raw.Close()
		return nil, e
	}
	c := &ProtectedClient{budget: recordingBudget(ctx), raw: raw, account: a, deps: d, use: use, sudo: s, plain: plain, lease: make(chan struct{}, 1), done: make(chan struct{})}
	c.lease <- struct{}{}
	return c, nil
}
func (*ProtectedClient) Format(w fmt.State, _ rune) { _, _ = io.WriteString(w, "protected client") }

// MarshalJSON refuses serialization of an owned connection.
func (*ProtectedClient) MarshalJSON() ([]byte, error) { return nil, ErrInvalidInvocation }

// UnmarshalJSON cannot create a connection or change an existing owner.
func (*ProtectedClient) UnmarshalJSON([]byte) error { return ErrInvalidInvocation }

// Close is idempotent and wakes queued callers before they can launch work.
func (c *ProtectedClient) Close() error {
	if c == nil || c.raw == nil {
		return nil
	}
	c.closeOnce.Do(func() {
		c.closed.Store(true)
		if c.done != nil {
			close(c.done)
		}
		c.closeErr = c.raw.Close()
	})
	return c.closeErr
}
func (c *ProtectedClient) acquire(ctx context.Context, w credprotect.AdmissionWindow) (func(), error) {
	if c == nil || c.raw == nil || c.lease == nil || c.done == nil || c.closed.Load() {
		return nil, ownedError(ErrInvalidInvocation)
	}
	admit, cancel, e := w.AdmissionContext(ctx)
	if e != nil {
		return nil, ownedError(e)
	}
	defer cancel()
	select {
	case <-admit.Done():
		return nil, ownedError(admit.Err())
	case <-c.done:
		return nil, ownedError(ErrInvalidInvocation)
	case <-c.lease:
	}
	release := func() { c.lease <- struct{}{} }
	if c.closed.Load() {
		release()
		return nil, ownedError(ErrInvalidInvocation)
	}
	if e = w.CheckStart(ctx); e != nil {
		release()
		return nil, ownedError(e)
	}
	return release, nil
}
func (c *ProtectedClient) session(need credprotect.Requirement, w credprotect.AdmissionWindow) (*SudoCommandSession, error) {
	protection, e := attemptProtection(c.deps.Store, c.deps.Store, need, w)
	if e != nil {
		return nil, e
	}
	return &SudoCommandSession{client: c.raw, account: c.account, catalog: c.sudo.catalog, deps: SudoSessionDependencies{Protection: protection, Owner: c.deps.Owner, Profiles: NewStoredSudoProfiles(c.deps.Store)}}, nil
}
func (c *ProtectedClient) password(ctx context.Context) (credprotect.PreparedAuthentication, error) {
	ring, e := c.deps.Keyrings.Current(ctx)
	if e != nil {
		return credprotect.PreparedAuthentication{}, e
	}
	return c.deps.Store.PrepareAuthentication(ctx, c.account, credprotect.SecretPassword, &ring)
}
func (c *ProtectedClient) recording(ctx context.Context, r ProtectedResult, e error) error {
	if errors.Is(e, ErrNotRecorded) {
		_ = c.Close()
		return ownedError(enqueueRecording(ctx, c.deps.Retry, r, e))
	}
	return ownedError(e)
}
func (c *ProtectedClient) completedSudo(ctx context.Context, r SudoExecutionResult, e error) error {
	if r.Execution == ExecutionNotEstablished && !r.Complete || ctx.Err() != nil {
		_ = c.Close()
	}
	return c.recording(ctx, r.Attempt, e)
}
func validPasswordVerification(r SudoVerificationResult) bool {
	return r.Complete && r.ExitStatus != nil && *r.ExitStatus == 0 && r.PasswordSent && r.Attempt.Outcome == credprotect.OutcomeVerified && r.Attempt.Kind == credprotect.KindVerification && recordedCompletion(r.Attempt)
}
func (c *ProtectedClient) active(ctx context.Context, p credprotect.PreparedAuthentication) error {
	var st credprotect.Status
	e := completeOwned(ctx, func(check context.Context) error { var err error; st, err = c.deps.Store.Status(check, p); return err })
	if e != nil {
		return e
	}
	if st.Mode == credprotect.ModeActive {
		return nil
	}
	return statusRefusal(st, credprotect.KindOrdinary)
}

// RunSudo selects mode before execution. Verification and command keep distinct
// evidence and profiles while sharing this one lease and admission window.
func (c *ProtectedClient) RunSudo(ctx context.Context, selection ManifestSelection, mode CommandMode, limits ExecutionLimits, w credprotect.AdmissionWindow) (ProtectedSudoResult, error) {
	if c != nil && c.budget != nil {
		ctx = withRecordingBudget(ctx, c.budget)
		original, err := c.budget.Window()
		if err != nil {
			return ProtectedSudoResult{}, ownedError(err)
		}
		w = original
	}
	result := ProtectedSudoResult{Command: SudoExecutionResult{Execution: ExecutionNotStarted}}
	release, e := c.acquire(ctx, w)
	if e != nil {
		return result, e
	}
	defer release()
	if mode != CommandCached && mode != CommandPassword {
		return result, ownedError(ErrInvalidInvocation)
	}
	if mode == CommandPassword && c.use == Liveness {
		return result, credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, nil, nil)
	}
	admit, stop, e := w.AdmissionContext(ctx)
	if e != nil {
		return result, ownedError(e)
	}
	defer stop()
	s, e := c.session(credprotect.RequireActive, w)
	if e != nil {
		return result, ownedError(e)
	}
	invocation, e := s.ResolveCommand(admit, selection, mode, limits)
	if e != nil {
		return result, ownedError(e)
	}
	if mode == CommandCached {
		result.Command, e = s.executeOwned(ctx, invocation, credprotect.PreparedAuthentication{}, false, w)
		return result, c.completedSudo(ctx, result.Command, e)
	}
	// Check command evidence before any dedicated password verification.
	if _, e = s.profile(admit, invocation, false); e != nil {
		return result, ownedError(e)
	}
	password, e := c.password(admit)
	if e != nil {
		return result, ownedError(e)
	}
	state, e := c.deps.Store.Status(admit, password)
	if e != nil {
		return result, ownedError(e)
	}
	if state.Mode == credprotect.ModeVerifying {
		verify, e := c.session(credprotect.RequireVerification, w)
		if e != nil {
			return result, ownedError(e)
		}
		v, e := verify.ResolveVerification(admit, limits)
		if e != nil {
			return result, ownedError(e)
		}
		raw, e := verify.executeOwned(ctx, v.invocation, password, true, w)
		vr := SudoVerificationResult{InvocationDigest: raw.InvocationDigest, Execution: raw.Execution, Stdout: raw.Stdout, Stderr: raw.Stderr, ExitStatus: raw.ExitStatus, Complete: raw.Complete, PromptSeen: raw.PromptSeen, PasswordSent: raw.PasswordSent, Attempt: raw.Attempt}
		result.Verification = &vr
		e = c.completedSudo(ctx, raw, e)
		obsolete := e != nil && !vr.Attempt.Reserved && errors.Is(e, credprotect.ErrNotVerifying)
		if e != nil && !obsolete {
			return result, e
		}
		if !obsolete && !validPasswordVerification(vr) {
			return result, credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, nil, nil)
		}
		work, done, we := w.WorkContext(ctx)
		if we != nil {
			return result, ownedError(we)
		}
		e = c.active(work, password)
		done()
		if e != nil {
			return result, ownedError(e)
		}
	} else if state.Mode != credprotect.ModeActive {
		return result, statusRefusal(state, credprotect.KindOrdinary)
	}
	result.Command, e = s.executeOwned(ctx, invocation, password, false, w)
	return result, c.completedSudo(ctx, result.Command, e)
}

// VerifySudoPassword uses only the built-in verification, never a command.
func (c *ProtectedClient) VerifySudoPassword(ctx context.Context, limits ExecutionLimits, w credprotect.AdmissionWindow) (SudoVerificationResult, error) {
	if c != nil && c.budget != nil {
		ctx = withRecordingBudget(ctx, c.budget)
		original, err := c.budget.Window()
		if err != nil {
			return SudoVerificationResult{}, ownedError(err)
		}
		w = original
	}
	var result SudoVerificationResult
	release, e := c.acquire(ctx, w)
	if e != nil {
		return result, e
	}
	defer release()
	if c.use == Liveness {
		return result, credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, nil, nil)
	}
	admit, stop, e := w.AdmissionContext(ctx)
	if e != nil {
		return result, ownedError(e)
	}
	defer stop()
	password, e := c.password(admit)
	if e != nil {
		return result, ownedError(e)
	}
	st, e := c.deps.Store.Status(admit, password)
	if e != nil {
		return result, ownedError(e)
	}
	if st.Mode == credprotect.ModeActive {
		return result, ownedError(credprotect.ErrNotVerifying)
	}
	if st.Mode != credprotect.ModeVerifying {
		return result, statusRefusal(st, credprotect.KindVerification)
	}
	s, e := c.session(credprotect.RequireVerification, w)
	if e != nil {
		return result, ownedError(e)
	}
	v, e := s.ResolveVerification(admit, limits)
	if e != nil {
		return result, ownedError(e)
	}
	raw, e := s.executeOwned(ctx, v.invocation, password, true, w)
	result = SudoVerificationResult{InvocationDigest: raw.InvocationDigest, Execution: raw.Execution, Stdout: raw.Stdout, Stderr: raw.Stderr, ExitStatus: raw.ExitStatus, Complete: raw.Complete, PromptSeen: raw.PromptSeen, PasswordSent: raw.PasswordSent, Attempt: raw.Attempt}
	e = c.completedSudo(ctx, raw, e)
	if e != nil {
		return result, e
	}
	if !validPasswordVerification(result) {
		return result, credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, nil, nil)
	}
	work, done, e := w.WorkContext(ctx)
	if e != nil {
		return result, ownedError(e)
	}
	defer done()
	return result, ownedError(c.active(work, password))
}

func statusRefusal(st credprotect.Status, kind credprotect.Kind) error {
	detail := st.Recovery.Ordinary
	if kind == credprotect.KindVerification {
		detail = st.Recovery.Verification
	}
	var cause error
	switch st.Mode {
	case credprotect.ModePaused:
		cause = credprotect.ErrPaused
	case credprotect.ModeBlocked:
		cause = credprotect.ErrBlocked
		if detail.Refusal == credprotect.AdmissionLateralBlock {
			cause = credprotect.ErrLateralBlock
		}
	case credprotect.ModeVerifying:
		cause = credprotect.ErrVerifying
	case credprotect.ModeActive:
		cause = credprotect.ErrNotVerifying
	default:
		cause = credprotect.ErrInvalid
	}
	return credprotect.NewAttemptFailure(credprotect.RefusalReason(cause), cause, &detail)
}
