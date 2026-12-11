package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"reflect"
	"time"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
	"github.com/Hanalyx/openwatch/internal/sshkey"
	"github.com/google/uuid"
)

// KeyringSource supplies a loaded snapshot, never startup or rotation work.
type KeyringSource interface {
	Current(context.Context) (fingerprint.Keyring, error)
}

// SettlementEnqueuer retains recording work, never a connection or command.
type SettlementEnqueuer interface {
	Enqueue(context.Context, uuid.UUID, credprotect.Outcome) error
}

// ProtectedDependencies are trusted composition for future consumer wiring.
type ProtectedDependencies struct {
	Store       *credprotect.Store
	Keyrings    KeyringSource
	Owner       credprotect.Owner
	KnownHosts  KnownHostsStore
	HostKeyMode Mode
	Retry       SettlementEnqueuer
}

// LoginChoice explicitly selects primary and optional ACTIVE-only fallback.
type LoginChoice uint8

const (
	KeyOnly LoginChoice = iota + 1
	PasswordOnly
	KeyThenActivePassword
)

// ConnectionUse limits password sudo independently of protected SSH login.
type ConnectionUse uint8

const (
	General ConnectionUse = iota + 1
	Liveness
)

// ConnectRequest contains only pinned inventory selection and bounded hints.
type ConnectRequest struct {
	HostID, CredentialID uuid.UUID
	Login                LoginChoice
	Use                  ConnectionUse
	PasswordMethod       string
	HandshakeTimeout     time.Duration
}

// ConnectAttempt retains each leg's evidence, including failure before Reserve.
type ConnectAttempt struct {
	SecretKind credprotect.SecretKind
	Kind       credprotect.Kind
	Result     ProtectedResult
	Failure    *credprotect.AttemptFailure
}

// ConnectReport owns its per-leg evidence; it contains no secret material.
type ConnectReport struct{ Attempts []ConnectAttempt }

// ProtectedSudoResult preserves verification even when a later command refuses.
type ProtectedSudoResult struct {
	Verification *SudoVerificationResult
	Command      SudoExecutionResult
}

// CommandReport separates raw plain-command results from protection failures.
type CommandReport struct {
	Stdout, Stderr []byte
	ExitStatus     *int
	Complete       bool
	Execution      ExecutionEvidence
}

// ProtectedConnector has no mutable current-operation state or background loop.
type ProtectedConnector struct{ deps ProtectedDependencies }

func nilDependency(v any) bool {
	if v == nil {
		return true
	}
	r := reflect.ValueOf(v)
	switch r.Kind() {
	case reflect.Pointer, reflect.Interface, reflect.Map, reflect.Slice, reflect.Func, reflect.Chan:
		return r.IsNil()
	}
	return false
}
func validProtectedDependencies(d ProtectedDependencies) bool {
	return d.Store != nil && !nilDependency(d.Keyrings) && !nilDependency(d.KnownHosts) && !nilDependency(d.Retry) && (d.HostKeyMode == ModeStrict || d.HostKeyMode == ModeTOFU) && d.Owner.Registration != uuid.Nil && d.Owner.Machine != "" && d.Owner.BootID != "" && d.Owner.PIDNamespace != "" && d.Owner.PID > 0 && d.Owner.Start != ""
}

// NewProtectedConnector checks the retained owner without registration writes.
// It neither loads keys nor starts a retry queue, scheduler or consumer.
func NewProtectedConnector(ctx context.Context, deps ProtectedDependencies) (*ProtectedConnector, error) {
	if ctx == nil || !validProtectedDependencies(deps) {
		return nil, credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, credprotect.ErrInvalid, nil)
	}
	check, cancel := context.WithTimeout(ctx, settleTimeout)
	defer cancel()
	if e := deps.Store.CheckOwner(check, deps.Owner); e != nil {
		return nil, ownedError(e)
	}
	return &ProtectedConnector{deps: deps}, nil
}
func (*ProtectedConnector) Format(w fmt.State, _ rune) {
	_, _ = io.WriteString(w, "protected connector")
}

func ownedError(e error) error {
	if e == nil {
		return nil
	}
	var old *credprotect.AttemptFailure
	if errors.As(e, &old) && !errors.Is(e, ErrNotRecorded) {
		// Policy distinguishes its admission timer from caller cancellation.
		// Keep that decision, its diagnostics and the complete error chain.
		return e
	}
	reason := credprotect.RefusalReason(e)
	switch {
	case errors.Is(e, ErrNotRecorded):
		reason = credprotect.FailureNotRecorded
	case errors.Is(e, credprotect.ErrAdmissionWindowExpired):
		reason = credprotect.FailureAdmissionExpired
	case errors.Is(e, context.Canceled) || errors.Is(e, context.DeadlineExceeded):
		reason = credprotect.FailureCanceled
	case errors.Is(e, ErrHostKeyUnknown) || errors.Is(e, ErrHostKeyMismatch):
		reason = credprotect.FailureHostKeyRefused
	case errors.Is(e, ErrMethodNotOffered):
		reason = credprotect.FailureMethodNotOffered
	case errors.Is(e, ErrUnsupportedExchange):
		reason = credprotect.FailureUnsupportedProfile
	case errors.Is(e, ErrAuthFailed):
		reason = credprotect.FailureAuthUnsuccessful
	case errors.Is(e, sshkey.ErrWeakKey):
		reason = credprotect.FailureWeakKey
	case errors.Is(e, sshkey.ErrInvalidKey) && !errors.Is(e, credprotect.ErrLocalKeyDecryptFailed):
		reason = credprotect.FailureInvalidKey
	case errors.Is(e, ErrSudoPasswordRequired):
		reason = credprotect.FailureSudoPasswordRequired
	case errors.Is(e, ErrSudoRefused):
		reason = credprotect.FailureSudoRefused
	case errors.Is(e, ErrExecutionNotEstablished):
		reason = credprotect.FailureExecutionNotEstablished
	case errors.Is(e, ErrManifest) || errors.Is(e, ErrInvalidInvocation) || errors.Is(e, ErrUnsupportedInvocation):
		reason = credprotect.FailurePolicyRefused
	case errors.Is(e, ErrSudoProfile):
		reason = credprotect.FailureNoProfile
	case errors.Is(e, ErrConnect) || errors.Is(e, ErrDialTimeout):
		reason = credprotect.FailureTransport
	}
	if errors.As(e, &old) && old.Reason == reason {
		return e
	}
	return credprotect.NewAttemptFailure(reason, e, nil)
}
func addConnectAttempt(report *ConnectReport, kind credprotect.SecretKind, r ProtectedResult, e error) {
	var failure *credprotect.AttemptFailure
	if e != nil {
		wrapped := ownedError(e)
		if !errors.As(wrapped, &failure) {
			failure = credprotect.NewAttemptFailure(credprotect.FailureProtectionUnavailable, wrapped, nil)
		}
	}
	report.Attempts = append(report.Attempts, ConnectAttempt{SecretKind: kind, Kind: r.Kind, Result: r, Failure: failure})
}
func recordedCompletion(r ProtectedResult) bool {
	return r.Reserved && r.Submission != uuid.Nil && r.Settled.Released && !r.Settled.Late && !r.Settled.Duplicate && !r.Settled.Overridden
}
func reportSubmitted(r AuthReport) bool {
	for _, a := range r.Attempts {
		if a.Submissions != 0 {
			return true
		}
	}
	return false
}
func supportedLogin(r AuthReport) bool {
	for _, a := range r.Attempts {
		if a.Unsupported || a.Result == ResultPartial {
			return false
		}
	}
	return true
}
func enqueueRecording(ctx context.Context, q SettlementEnqueuer, r ProtectedResult, e error) error {
	if !errors.Is(e, ErrNotRecorded) || !r.Reserved {
		return e
	}
	if qe := recordOwned(ctx, func(record context.Context) error { return q.Enqueue(record, r.Submission, r.Outcome) }); qe != nil {
		return errors.Join(e, qe)
	}
	return e
}
func (c *ProtectedConnector) preparePassword(ctx context.Context, a credprotect.AccountSnapshot) (credprotect.PreparedAuthentication, error) {
	ring, e := c.deps.Keyrings.Current(ctx)
	if e != nil {
		return credprotect.PreparedAuthentication{}, e
	}
	return c.deps.Store.PrepareAuthentication(ctx, a, credprotect.SecretPassword, &ring)
}

// Connect pins one account. Only an explicit primary attempt may verify it.
func (c *ProtectedConnector) Connect(ctx context.Context, r ConnectRequest, w credprotect.AdmissionWindow) (*ProtectedClient, ConnectReport, error) {
	var report ConnectReport
	if c == nil || !validProtectedDependencies(c.deps) || r.HostID == uuid.Nil || r.Login < KeyOnly || r.Login > KeyThenActivePassword || r.Use < General || r.Use > Liveness || r.HandshakeTimeout <= 0 || r.HandshakeTimeout > DefaultDialTimeout || (r.PasswordMethod != "" && r.PasswordMethod != MethodPassword && r.PasswordMethod != MethodKeyboardInteractive) {
		return nil, report, ownedError(credprotect.ErrInvalid)
	}
	admit, stop, e := w.AdmissionContext(ctx)
	if e != nil {
		return nil, report, ownedError(e)
	}
	defer stop()
	a, e := c.deps.Store.PrepareAccount(admit, r.HostID, r.CredentialID)
	if e != nil {
		return nil, report, ownedError(e)
	}
	return c.connectAccount(ctx, admit, a, r, w)
}

func (c *ProtectedConnector) connectAccount(ctx, admit context.Context, a credprotect.AccountSnapshot, r ConnectRequest, w credprotect.AdmissionWindow) (*ProtectedClient, ConnectReport, error) {
	var report ConnectReport
	methods, e := c.deps.Store.AuthenticationMethods(admit, a)
	if e != nil {
		return nil, report, ownedError(e)
	}
	if r.Login == KeyOnly && !methods.Key || r.Login == PasswordOnly && !methods.Password || r.Login == KeyThenActivePassword && (!methods.Key || !methods.Password) {
		return nil, report, ownedError(credprotect.ErrInvalid)
	}
	opts := ProtectedOptions{Mode: c.deps.HostKeyMode, Store: c.deps.KnownHosts, Timeout: r.HandshakeTimeout, Protection: c.deps.Store, PasswordMethod: r.PasswordMethod, Owner: c.deps.Owner}
	if r.Login == PasswordOnly {
		p, err := c.preparePassword(admit, a)
		if err != nil {
			addConnectAttempt(&report, credprotect.SecretPassword, ProtectedResult{}, err)
			return nil, report, ownedError(err)
		}
		client, result, err := c.dialPrepared(ctx, p, opts, credprotect.AutomaticSSH, r.Use, w)
		addConnectAttempt(&report, credprotect.SecretPassword, result, err)
		return client, report, err
	}
	key, err := c.deps.Store.PrepareAuthentication(admit, a, credprotect.SecretKey, nil)
	eligible := false
	if err != nil {
		addConnectAttempt(&report, credprotect.SecretKey, ProtectedResult{}, err)
		eligible = r.Login == KeyThenActivePassword && errors.Is(err, credprotect.ErrLocalKeyDecryptFailed)
		if !eligible {
			return nil, report, ownedError(err)
		}
	} else {
		client, result, dialErr := c.dialPrepared(ctx, key, opts, credprotect.AutomaticSSH, r.Use, w)
		addConnectAttempt(&report, credprotect.SecretKey, result, dialErr)
		if dialErr == nil {
			return client, report, nil
		}
		eligible = r.Login == KeyThenActivePassword && errors.Is(dialErr, ErrMethodNotOffered) && !errors.Is(dialErr, ErrNotRecorded) && !errors.Is(dialErr, ErrProtected) && result.Outcome == credprotect.OutcomeNotSubmitted && recordedCompletion(result) && !reportSubmitted(result.Report) && supportedLogin(result.Report)
		if !eligible {
			return nil, report, dialErr
		}
	}
	password, err := c.preparePassword(admit, a)
	if err != nil {
		addConnectAttempt(&report, credprotect.SecretPassword, ProtectedResult{}, err)
		return nil, report, ownedError(err)
	}
	client, result, err := c.dialPrepared(ctx, password, opts, credprotect.RequireActive, r.Use, w)
	addConnectAttempt(&report, credprotect.SecretPassword, result, err)
	return client, report, err
}

func (c *ProtectedConnector) dialPrepared(ctx context.Context, p credprotect.PreparedAuthentication, opts ProtectedOptions, need credprotect.Requirement, use ConnectionUse, w credprotect.AdmissionWindow) (*ProtectedClient, ProtectedResult, error) {
	var result ProtectedResult
	base := opts.Protection
	if base == nil {
		base = c.deps.Store
	}
	protection, e := attemptProtection(c.deps.Store, base, need, w)
	if e != nil {
		return nil, result, ownedError(e)
	}
	opts.Protection = protection
	raw, result, e := protectedDialOwned(ctx, p, opts, w)
	if e != nil {
		return nil, result, ownedError(enqueueRecording(ctx, c.deps.Retry, result, e))
	}
	if raw == nil || result.Outcome != credprotect.OutcomeVerified || !recordedCompletion(result) || !supportedLogin(result.Report) || result.Report.Outcomes[string(p.Kind())] != OutcomeVerified {
		if raw != nil {
			_ = raw.Close()
		}
		return nil, result, credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, nil, nil)
	}
	work, cancel, e := w.WorkContext(ctx)
	if e != nil {
		_ = raw.Close()
		return nil, result, ownedError(e)
	}
	defer cancel()
	var client *ProtectedClient
	e = completeOwned(work, func(check context.Context) error {
		status, err := c.deps.Store.Status(check, p)
		if err != nil {
			return err
		}
		if status.Mode != credprotect.ModeActive {
			return statusRefusal(status, credprotect.KindOrdinary)
		}
		client, err = newProtectedClient(check, raw, p.Account(), c.deps, use)
		return err
	})
	if e != nil || work.Err() != nil {
		_ = raw.Close()
		if e == nil {
			e = work.Err()
		}
		return nil, result, ownedError(e)
	}
	return client, result, nil
}
