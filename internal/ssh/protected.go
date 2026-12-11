package ssh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"time"

	"github.com/Hanalyx/openwatch/internal/credential"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/google/uuid"
	"golang.org/x/crypto/ssh"
)

// The protected dial submits one secret under credential protection
// (bugs/OW-122 slice 4, spec C-15). It reserves the submission before any
// network I/O, offers exactly one secret-bearing method, runs the fence
// immediately before the secret leaves, and settles the outcome however
// the dial ends. The bound is enforced here, at the transport: the method
// callbacks are the only place a secret is handed to crypto/ssh, and each
// returns an error, so crypto/ssh writes nothing, unless the fence passed.

// Protection is the part of credential protection a protected dial uses.
// *credprotect.Store implements it.
type Protection interface {
	CheckAccount(context.Context, credprotect.AccountSnapshot) error
	Reserve(ctx context.Context, r credprotect.Request) (credprotect.Submission, error)
	// Fence checks the bound account and material in its own transaction.
	// The first admitted stage is recorded before Fence returns.
	Fence(ctx context.Context, id uuid.UUID, stage credprotect.FenceStage,
		auth credprotect.PreparedAuthentication) error
	Settle(ctx context.Context, id uuid.UUID, outcome credprotect.Outcome) (credprotect.Result, error)
}

// Protected-dial errors. Each means nothing further was sent.
var (
	// ErrProtected: credential protection did not admit the submission. It
	// refused at reservation or at the fence, or it could not be reached.
	// It wraps the reason, a credprotect error where there is one.
	ErrProtected = errors.New("ssh: credential protection did not admit the submission")
	// ErrMethodNotOffered: the server does not offer a method for this
	// secret.
	ErrMethodNotOffered = errors.New("ssh: the server does not offer a method for this secret")
	// ErrUnsupportedExchange: the server asked for a login exchange outside
	// the supported profile: a keyboard-interactive round other than one
	// hidden prompt, or a further step after a partial success.
	ErrUnsupportedExchange = errors.New("ssh: the server requires an unsupported login exchange")
	// ErrNotRecorded: the outcome could not be recorded. The reservation
	// is left to expire, which records unknown and keeps the slot held.
	ErrNotRecorded = errors.New("ssh: the authentication outcome could not be recorded")
)

// errOneMethod ends the exchange after its one secret-bearing method.
var errOneMethod = errors.New("ssh: one secret-bearing method per dial")

// Methods a protected dial may submit a password with.
const (
	MethodPassword            = "password" // pragma: allowlist secret
	MethodKeyboardInteractive = "keyboard-interactive"
)

// DefaultReservationMargin is how long a reservation outlasts the dial's
// own bound, to cover the fence and settlement.
const DefaultReservationMargin = 15 * time.Second

// settleTimeout bounds recording the outcome. It runs on a context that
// the dial's cancellation does not reach, so an outcome is recorded even
// when the dial was canceled.
const settleTimeout = credprotect.RecordingReserve

// ProtectedOptions configures one protected dial.
type ProtectedOptions struct {
	Mode    Mode
	Store   KnownHostsStore
	Timeout time.Duration

	Protection Protection
	// PasswordMethod is the host's learned password method,
	// MethodPassword or MethodKeyboardInteractive. It is tried first when
	// the server offers it; otherwise the other one is, if offered. Empty
	// on first contact, which prefers MethodPassword.
	PasswordMethod string
	// Kind is the submission's kind; empty means credprotect.KindOrdinary.
	Kind credprotect.Kind
	// Owner holds the reservation. With credprotect.Store, supply the
	// process's startup RegisterOwner result. Empty captures an unregistered
	// local identity, which that store refuses.
	Owner credprotect.Owner
	// TTL is the reservation's lifetime; zero means Timeout plus
	// DefaultReservationMargin. It never ends before the dial's bound.
	TTL time.Duration
}

// ProtectedResult is what a protected dial reserved, sent and recorded.
type ProtectedResult struct {
	// Reserved: a submission was reserved. If false, nothing was sent and
	// nothing was recorded.
	Reserved   bool
	Submission uuid.UUID
	Kind       credprotect.Kind // Actual committed reservation kind.
	// Method is the method that carried the secret, or "" if none did.
	Method string
	// Outcome is the outcome settled, or would have been had ErrNotRecorded
	// not occurred. Empty when nothing was reserved.
	Outcome credprotect.Outcome
	Settled credprotect.Result
	Report  AuthReport
}

// ProtectedDial uses the prepared endpoint, exact login and selected method under
// credential protection. On success it returns a live client, which the
// caller must close. Every reserved submission is settled before it
// returns; if settlement fails, the client is closed and the error wraps
// ErrNotRecorded.
//
// Spec C-15.
func ProtectedDial(ctx context.Context, auth credprotect.PreparedAuthentication, opts ProtectedOptions) (*ssh.Client, ProtectedResult, error) {
	return protectedDialProtocol(ctx, auth, opts, nil)
}

// protectedDialOwned adds only the private owned-start window.
func protectedDialOwned(ctx context.Context, auth credprotect.PreparedAuthentication, opts ProtectedOptions, window credprotect.AdmissionWindow) (*ssh.Client, ProtectedResult, error) {
	work, cancel, err := window.WorkContext(ctx)
	if err != nil {
		return nil, ProtectedResult{}, err
	}
	defer cancel()
	return protectedDialProtocol(work, auth, opts, &window)
}

func protectedDialProtocol(ctx context.Context, auth credprotect.PreparedAuthentication, opts ProtectedOptions, window *credprotect.AdmissionWindow) (*ssh.Client, ProtectedResult, error) {
	var res ProtectedResult
	cred, err := auth.TransportCredential()
	if err != nil {
		return nil, res, fmt.Errorf("%w: %w", ErrProtected, err)
	}
	endpoint, port := auth.Account().Endpoint()
	host := endpoint.String()
	opts, err = opts.complete()
	if err != nil {
		return nil, res, err
	}
	g := &gate{opts: opts, auth: auth, kind: string(auth.Kind()), rec: newAuthRecorder(), window: window}
	g.obs = &authObserver{rec: g.rec}
	g.cred = cred
	if auth.Kind() == credprotect.SecretKey {
		g.signer, err = parseSigner([]byte(cred.PrivateKey), cred.PrivateKeyPassphrase)
	}
	if err != nil {
		// Nothing was reserved and nothing sent; a key that cannot be
		// decrypted is local_decrypt_failed, which changes nothing.
		res.Report = AuthReport{Outcomes: map[string]OutcomeKind{g.kind: OutcomeNotSubmitted}}
		if isLocalDecryptFailure(err) {
			res.Report.Outcomes[g.kind] = OutcomeLocalDecryptFailed
		}
		return nil, res, err
	}

	sub, err := opts.Protection.Reserve(ctx, credprotect.Request{
		Authentication: auth,
		Kind:           opts.Kind, Stage: "ssh", Owner: opts.Owner, TTL: opts.TTL,
	})
	if err != nil {
		return nil, res, fmt.Errorf("%w: %w", ErrProtected, err)
	}
	res.Reserved, res.Submission, res.Kind = true, sub.ID, sub.Kind
	g.sub = sub.ID
	g.deadline = sub.Deadline

	client, herr := g.dial(ctx, host, int(port))

	// Capture the owned work cause when transport stops. The dial's own timer
	// is separate; later settlement cancellation must not change this cause.
	var transportCause error
	if window != nil && herr != nil {
		transportCause = ctx.Err()
	}

	res.Report = g.rec.report([]string{g.kind})
	res.Outcome = g.outcome(res.Report)
	if sentWith(res.Report) {
		res.Method = g.method
	}
	err = recordOwned(ctx, func(sctx context.Context) error {
		var settleErr error
		res.Settled, settleErr = opts.Protection.Settle(sctx, sub.ID, res.Outcome)
		return settleErr
	})
	if err != nil {
		if client != nil {
			_ = client.Close()
		}
		recordErr := fmt.Errorf("%w: %w", ErrNotRecorded, err)
		if window != nil && herr != nil {
			recordErr = errors.Join(recordErr, herr, transportCause)
		}
		return nil, res, recordErr
	}
	if herr != nil {
		dialErr := g.dialErr(herr, res.Outcome)
		if transportCause != nil {
			dialErr = errors.Join(dialErr, transportCause)
		}
		return nil, res, dialErr
	}
	return client, res, nil
}

// complete validates opts for cred and fills the defaults.
func (o ProtectedOptions) complete() (ProtectedOptions, error) {
	if o.Protection == nil {
		return o, errors.New("ssh: protected dial needs Protection")
	}
	if o.PasswordMethod != "" && o.PasswordMethod != MethodPassword && o.PasswordMethod != MethodKeyboardInteractive {
		return o, fmt.Errorf("ssh: protected dial: unknown password method %q", o.PasswordMethod)
	}
	if o.Timeout <= 0 || o.Timeout > DefaultDialTimeout {
		o.Timeout = DefaultDialTimeout
	}
	if o.Store == nil {
		o.Store = NewMemoryStore()
	}
	if o.Kind == "" {
		o.Kind = credprotect.KindOrdinary
	}
	if o.TTL < o.Timeout {
		o.TTL = o.Timeout + DefaultReservationMargin
	}
	if o.Owner == (credprotect.Owner{}) {
		owner, err := credprotect.SelfOwner()
		if err != nil {
			return o, err
		}
		o.Owner = owner
	}
	return o, nil
}

// gate runs one protected dial's authentication. crypto/ssh calls its
// methods from the goroutine running the handshake, one at a time, and
// the dial reads it only after the handshake has returned.
type gate struct {
	window   *credprotect.AdmissionWindow
	opts     ProtectedOptions
	ctx      context.Context
	sub      uuid.UUID
	deadline time.Time
	cred     *credential.Credential // only the secret being sent
	signer   ssh.Signer
	auth     credprotect.PreparedAuthentication
	kind     string
	rec      *authRecorder
	obs      *authObserver

	offered  bool   // the one method was handed to crypto/ssh
	method   string // that method
	answered bool   // keyboard-interactive answered its hidden prompt
	partial  bool   // the server accepted the secret as one step of several
	abort    error  // why the gate ended the exchange
}

// dial connects and runs the handshake, bounded by opts.Timeout.
func (g *gate) dial(ctx context.Context, host string, port int) (*ssh.Client, error) {
	dctx, cancel := context.WithTimeout(ctx, g.opts.Timeout)
	defer cancel()
	if g.window != nil && mutationLaunchClock(ctx) && !g.deadline.IsZero() {
		if !time.Now().Before(g.deadline) {
			return nil, errors.Join(credprotect.ErrAdmissionWindowExpired, context.DeadlineExceeded)
		}
		reserved, done := context.WithDeadline(dctx, g.deadline)
		defer done()
		dctx = reserved
	}
	g.ctx = dctx
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	if g.window != nil {
		if err := g.window.CheckStart(dctx); err != nil {
			return nil, err
		}
	}
	conn, err := netDial(dctx, "tcp", addr)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || isNetTimeout(err) {
			// The network poller can report expiry before the parent's timer
			// publishes Err. Preserve an expired owner deadline only when it
			// also selected this dial's bound, not a shorter transport timer.
			ownerEnd, ownerBound := ctx.Deadline()
			dialEnd, dialBound := dctx.Deadline()
			if g.window != nil && ownerBound && dialBound && ownerEnd.Equal(dialEnd) && !time.Now().Before(ownerEnd) {
				return nil, errors.Join(ErrDialTimeout, context.DeadlineExceeded)
			}
			return nil, ErrDialTimeout
		}
		return nil, fmt.Errorf("%w: %v", ErrConnect, sanitizeNetErr(err))
	}
	cfg := &ssh.ClientConfig{
		User:            g.cred.Username,
		HostKeyCallback: hostKeyCallback(g.opts.Mode, g.opts.Store, host),
		Timeout:         g.opts.Timeout,
		// No Auth list: the gate chooses every method, and only one.
		AuthCallback: g.next,
	}
	return handshake(dctx, conn, addr, cfg, g.obs, DialOptions{}, g.cred)
}

// next is the ClientConfig.AuthCallback. After "none" it hands crypto/ssh
// the one method for the secret, if the server offers it; after that
// method it ends the exchange, whatever the method's result.
func (g *gate) next(ac *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
	_, _ = g.rec.afterMethod(ac)
	if g.offered {
		if len(ac.PartialSuccessMethods) > 0 {
			// The secret was accepted as one step of a multi-step login
			// (RFC 4252 section 5.1), which is unsupported.
			g.partial = true
			if g.abort == nil {
				g.abort = ErrUnsupportedExchange
			}
		}
		if g.abort == nil {
			g.abort = errOneMethod
		}
		return nil, g.abort
	}
	g.offered = true
	g.method = g.pick(ac.AllowedMethods)
	switch g.method {
	case "publickey":
		return ssh.PublicKeysCallback(g.signers), nil
	case MethodPassword:
		return ssh.PasswordCallback(g.password), nil
	case MethodKeyboardInteractive:
		return ssh.KeyboardInteractive(g.challenge), nil
	}
	g.abort = ErrMethodNotOffered
	return nil, g.abort
}

// pick chooses the method for the secret among those the server offers,
// or "" when it offers none.
func (g *gate) pick(offered []string) string {
	order := []string{"publickey"}
	if g.kind == SecretKindPassword {
		order = []string{MethodPassword, MethodKeyboardInteractive}
		if g.opts.PasswordMethod == MethodKeyboardInteractive {
			order = []string{MethodKeyboardInteractive, MethodPassword}
		}
	}
	for _, m := range order {
		if slices.Contains(offered, m) {
			return m
		}
	}
	return ""
}

// fence runs credential protection's fence immediately before the secret
// is handed to crypto/ssh. The fence reads the credential again through
// the store transaction while it holds the host and credential locks.
// An edit committed before the fence is seen. Each method reaches it once:
// password and publickey call it once per method, and keyboard-interactive
// answers one hidden prompt and ends the exchange on a refusal. Any error
// means: send nothing.
func (g *gate) fence(stage credprotect.FenceStage) error {
	if err := g.opts.Protection.Fence(g.ctx, g.sub, stage, g.auth); err != nil {
		g.abort = fmt.Errorf("%w: %w", ErrProtected, err)
		return g.abort
	}
	return nil
}

func (g *gate) password() (string, error) {
	if err := g.fence(credprotect.FenceSSHPassword); err != nil {
		return "", err
	}
	g.obs.note(PreferPassword)
	g.rec.sent(MethodPassword, SecretKindPassword)
	return g.cred.Password, nil
}

// signers is the publickey method's callback. The key's query and its
// signature both follow it, so the fence runs before either.
func (g *gate) signers() ([]ssh.Signer, error) {
	if err := g.fence(credprotect.FenceSSHPublicKey); err != nil {
		return nil, err
	}
	g.obs.note(PreferKey)
	g.rec.sent("publickey", SecretKindKey)
	return []ssh.Signer{g.signer}, nil
}

// challenge answers keyboard-interactive rounds within the supported
// profile: across the whole exchange, one hidden prompt, which the
// password answers, and rounds with no prompt. Any other round is refused
// before anything is written: a visible prompt, a round of several
// prompts, or a second hidden prompt.
func (g *gate) challenge(_, _ string, questions []string, echos []bool) ([]string, error) {
	hidden, visible := 0, 0
	for _, e := range echos {
		if e {
			visible++
		} else {
			hidden++
		}
	}
	if visible > 0 || hidden > 1 || (hidden == 1 && g.answered) || len(echos) != len(questions) {
		g.rec.kbdRefused()
		g.abort = ErrUnsupportedExchange
		return nil, g.abort
	}
	if hidden == 0 {
		return []string{}, nil
	}
	if err := g.fence(credprotect.FenceSSHKeyboardInteractive); err != nil {
		return nil, err
	}
	g.answered = true
	g.obs.note(PreferPassword)
	g.rec.sent(MethodKeyboardInteractive, SecretKindPassword)
	return []string{g.cred.Password}, nil
}

// outcome is the outcome to settle for the dial's report. A partial
// success is unsupported_profile: the secret was accepted, but the login
// needs a step this dial does not take, so it is neither a failure nor
// grounds for recovery. An outcome the dial cannot name is unknown, which
// blocks: it never admits.
func (g *gate) outcome(rep AuthReport) credprotect.Outcome {
	if g.partial {
		return credprotect.OutcomeUnsupportedProfile
	}
	switch rep.Outcomes[g.kind] {
	case OutcomeVerified:
		return credprotect.OutcomeVerified
	case OutcomeUnsuccessful:
		return credprotect.OutcomeUnsuccessful
	case OutcomeAmbiguous:
		return credprotect.OutcomeAmbiguous
	case OutcomeUnsupportedProfile:
		return credprotect.OutcomeUnsupportedProfile
	case OutcomeNotSubmitted:
		return credprotect.OutcomeNotSubmitted
	case OutcomeLocalDecryptFailed:
		return credprotect.OutcomeLocalDecryptFailed
	}
	return credprotect.OutcomeUnknown
}

// dialErr is the error a failed protected dial returns: the gate's own
// reason where it ended the exchange, otherwise the dial's.
func (g *gate) dialErr(herr error, outcome credprotect.Outcome) error {
	switch {
	case errors.Is(g.abort, ErrProtected):
		return g.abort
	case outcome == credprotect.OutcomeUnsupportedProfile:
		return ErrUnsupportedExchange
	case errors.Is(g.abort, ErrMethodNotOffered):
		return ErrMethodNotOffered
	case outcome == credprotect.OutcomeUnsuccessful:
		return ErrAuthFailed
	}
	return herr
}

// sentWith reports whether any method sent the secret.
func sentWith(rep AuthReport) bool {
	for _, a := range rep.Attempts {
		if a.Submissions > 0 {
			return true
		}
	}
	return false
}
