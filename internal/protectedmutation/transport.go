package protectedmutation

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"strconv"
	"strings"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	"github.com/Hanalyx/openwatch/internal/mutationresult"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

type mutationFactory struct{ op *Operation }
type mutationTransport struct{ op *Operation }

func newMutationFactory(o *Operation) (*mutationFactory, error) {
	if o == nil || o.state == nil {
		return nil, ErrInvalid
	}
	s := o.state
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.permitConsumed || s.entryState != "committed" || s.finishing || s.closed || s.cause != nil {
		return nil, ErrInvalid
	}
	return &mutationFactory{o}, nil
}
func (o *Operation) hostConfig() kensaapi.HostConfig {
	if o == nil || o.state == nil {
		return kensaapi.HostConfig{}
	}
	a, ok := o.state.origin.Account()
	if !ok {
		return kensaapi.HostConfig{}
	}
	ip, port := o.state.origin.Endpoint()
	return kensaapi.HostConfig{Hostname: ip.String(), Port: int(port), User: a.Username(), FleetID: o.HostID().String(), Sudo: true, StrictHostKeys: o.state.owner.deps.HostKeyMode == owssh.ModeStrict}
}
func (f *mutationFactory) Connect(ctx context.Context, h kensaapi.HostConfig) (kensaapi.Transport, error) {
	if f == nil || f.op == nil || f.op.state == nil || ctx == nil {
		return nil, ErrInvalid
	}
	s := f.op.state
	refuse := func(e error) (kensaapi.Transport, error) { s.latch(e); return nil, e }
	want := f.op.hostConfig()
	if h.Hostname != want.Hostname || h.Port != want.Port || h.User != want.User || h.FleetID != want.FleetID || h.Sudo != want.Sudo || h.StrictHostKeys != want.StrictHostKeys || h.KeyPath != "" || h.Password != "" || h.SudoPassword != "" || len(h.Capabilities) != 0 {
		return refuse(ErrInvalid)
	}
	select {
	case <-s.guard.Done():
		return refuse(ErrGuardLost)
	default:
	}
	s.mu.Lock()
	if !s.permitConsumed || s.connected || s.finishing || s.closed || s.transportClosed || s.cause != nil {
		cause := errors.Join(ErrInvalid, s.cause)
		s.mu.Unlock()
		return refuse(cause)
	}
	s.connected = true
	s.tasks.Add(1)
	s.mu.Unlock()
	defer s.tasks.Done()
	work, cancel, stop := operationContext(s.executionContext(), ctx)
	defer func() { stop(); cancel() }()
	if e := f.op.recheckNative(work); e != nil {
		return refuse(e)
	}
	admission, e := s.owner.deps.Process.Admission()
	if e != nil {
		return refuse(e)
	}
	if admission.Store != s.owner.deps.Store.state.deps.Observations {
		return refuse(ErrInvalid)
	}
	connector, e := owssh.NewProtectedConnector(work, owssh.ProtectedDependencies{Store: admission.Store, Owner: admission.Owner, Keyrings: admission.Keyrings, KnownHosts: s.owner.deps.KnownHosts, HostKeyMode: s.owner.deps.HostKeyMode, Retry: admission.Retry})
	if e != nil {
		return refuse(e)
	}
	client, report, e := connector.ConnectMutation(work, owssh.MutationConnectRequest{Origin: s.origin, HandshakeTimeout: 10 * time.Second}, s.budget)
	if client != nil {
		s.mu.Lock()
		closing := s.finishing || s.closed || s.transportClosed
		if !closing {
			s.client = client
		}
		s.mu.Unlock()
		if closing {
			e = errors.Join(e, ErrInvalid, client.Close())
		}
	}
	for _, attempt := range report.Attempts {
		var failure error
		if attempt.Failure != nil {
			failure = attempt.Failure
		}
		if se := s.appendSettlement(attempt.Result, failure); se != nil {
			e = errors.Join(e, se)
		}
	}
	if e == nil && s.owner.configureClient != nil {
		e = s.owner.configureClient(client)
	}
	s.mu.Lock()
	reject := s.finishing || s.closed || s.transportClosed || s.cause != nil
	if e == nil && !reject {
		s.client = client
	}
	s.mu.Unlock()
	if e != nil || reject {
		if client != nil {
			e = errors.Join(e, client.Close())
		}
		if reject {
			e = errors.Join(e, ErrInvalid)
		}
		return refuse(e)
	}
	return &mutationTransport{f.op}, nil
}
func (s *operationState) appendSettlement(r owssh.ProtectedResult, cause error) error {
	if !r.Reserved {
		return nil
	}
	leg := mutationresult.SettlementEvidence{SubmissionID: r.Submission, Outcome: string(r.Outcome), Recorded: !errors.Is(cause, owssh.ErrNotRecorded) && r.Settled.Released, Late: r.Settled.Late, Released: r.Settled.Released, Overridden: r.Settled.Overridden}
	a := s.origin.Provenance()
	e := s.budget.Record(func(ctx context.Context) error {
		return s.owner.deps.Store.state.deps.Pool.QueryRow(ctx, `SELECT b.profile_id,p.evidence_id FROM credprotect_submissions sub LEFT JOIN credprotect_sudo_submission_bindings b ON b.submission_id=sub.id LEFT JOIN credprotect_sudo_profiles p ON p.id=b.profile_id WHERE sub.id=$1 AND COALESCE(sub.host_id,sub.bound_host_id)=$2 AND COALESCE(sub.credential_id,sub.bound_credential_id)=$3 AND sub.username=lower(btrim($4))`, r.Submission, a.HostID, a.CredentialID, a.Username).Scan(&leg.ProfileID, &leg.EvidenceID)
	})
	if e != nil {
		leg.Recorded = false
	}
	s.mu.Lock()
	leg.Ordinal = len(s.report.Settlements)
	s.report.Settlements = append(s.report.Settlements, leg)
	s.mu.Unlock()
	if e != nil {
		return errors.Join(owssh.ErrNotRecorded, e)
	}
	return nil
}
func (s *operationState) closeTransport() error {
	s.mu.Lock()
	s.transportClosed = true
	client := s.client
	s.mu.Unlock()
	if client != nil {
		return client.Close()
	}
	return nil
}
func (t *mutationTransport) Close() error {
	if t == nil || t.op == nil || t.op.state == nil {
		return nil
	}
	e := t.op.state.closeTransport()
	t.op.state.latch(e)
	return e
}
func (*mutationTransport) ControlChannelSensitive() bool { return true }
func (t *mutationTransport) refuse() error {
	e := credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, owssh.ErrUnsupportedInvocation, nil)
	if t != nil && t.op != nil && t.op.state != nil {
		t.op.state.latch(e)
	}
	return e
}
func (t *mutationTransport) Put(context.Context, string, string, fs.FileMode) error {
	return t.refuse()
}
func (t *mutationTransport) Get(context.Context, string, string) error { return t.refuse() }
func (t *mutationTransport) Run(ctx context.Context, input string) (result *kensaapi.CommandResult, returned error) {
	if t == nil || t.op == nil || t.op.state == nil || ctx == nil {
		return nil, ErrInvalid
	}
	s := t.op.state
	refuse := func(e error) (*kensaapi.CommandResult, error) { s.latch(e); return nil, e }
	s.mu.Lock()
	if s.finishing || s.closed || s.transportClosed || s.client == nil || s.cause != nil {
		cause := errors.Join(ErrInvalid, s.cause)
		s.mu.Unlock()
		return nil, cause
	}
	s.tasks.Add(1)
	s.mu.Unlock()
	defer s.tasks.Done()
	work, cancel, stop := operationContext(s.executionContext(), ctx)
	defer func() { stop(); cancel() }()
	select {
	case <-work.Done():
		return refuse(work.Err())
	case <-s.commandGate:
	}
	defer func() { s.commandGate <- struct{}{} }()
	s.mu.Lock()
	cause := s.cause
	closed := s.finishing || s.closed || s.transportClosed
	s.mu.Unlock()
	if cause != nil {
		return nil, cause
	}
	if closed {
		return refuse(ErrInvalid)
	}
	if e := work.Err(); e != nil {
		return refuse(e)
	}
	select {
	case <-s.guard.Done():
		return refuse(ErrGuardLost)
	default:
	}
	selection, limits, e := s.owner.selectCommand(false, []byte(input))
	if e != nil {
		s.appendCommand(mutationresult.CommandEvidence{InputSHA256: hashText([]byte(input)), Mode: "refused", Execution: string(owssh.ExecutionNotStarted), Reason: failureReason(e), StartedAt: time.Now().UTC(), EndedAt: time.Now().UTC()})
		return refuse(e)
	}
	if !s.uidKnown {
		uid, uidLimits, e := owssh.KensaIdentitySelection()
		if e != nil {
			return refuse(e)
		}
		report, e := s.plain(work, uid, uidLimits, "identity")
		if e != nil {
			return refuse(e)
		}
		if !report.Complete || report.ExitStatus == nil || *report.ExitStatus != 0 || report.Execution != owssh.ExecutionEstablished {
			return refuse(owssh.ErrExecutionNotEstablished)
		}
		value := strings.TrimSpace(string(report.Stdout))
		n, e := strconv.ParseUint(value, 10, 32)
		if e != nil || value == "" {
			return refuse(owssh.ErrExecutionNotEstablished)
		}
		s.uidKnown = true
		s.root = n == 0
	}
	if s.root {
		selection, limits, e = s.owner.selectCommand(true, []byte(input))
		if e != nil {
			return refuse(e)
		}
	}
	var report owssh.CommandReport
	start := time.Now().UTC()
	if s.root {
		report, e = s.plain(work, selection, limits, "root")
	} else {
		policy, pe := s.owner.deps.Policy.LoadSecurity(work)
		if pe != nil {
			return refuse(pe)
		}
		w, we := s.budget.CommandWindow()
		if we != nil {
			return refuse(we)
		}
		mode, me := s.client.InventorySudoMode(work, selection, limits, w, policy.AllowCredentialSudoPassword)
		if me != nil {
			return refuse(me)
		}
		sudo, se := s.client.RunSudo(work, selection, mode, limits, w)
		e = se
		if verification := sudo.Verification; verification != nil {
			verificationCause := se
			if verification.Complete && verification.ExitStatus != nil && *verification.ExitStatus == 0 && verification.Attempt.Settled.Released {
				verificationCause = nil
			}
			if le := s.appendSettlement(verification.Attempt, verificationCause); le != nil {
				e = errors.Join(e, le)
			}
			s.appendCommand(mutationresult.CommandEvidence{InputSHA256: hashText([]byte("sudo-verification/v1")), InvocationSHA256: hex.EncodeToString(verification.InvocationDigest[:]), Mode: "verification", Execution: string(verification.Execution), Reason: failureReason(verificationCause), ExitStatus: verification.ExitStatus, Complete: verification.Complete, StartedAt: start, EndedAt: time.Now().UTC()})
		}
		if le := s.appendSettlement(sudo.Command.Attempt, se); le != nil {
			e = errors.Join(e, le)
		}
		report = owssh.CommandReport{Stdout: sudo.Command.Stdout, Stderr: sudo.Command.Stderr, ExitStatus: sudo.Command.ExitStatus, Complete: sudo.Command.Complete, Execution: sudo.Command.Execution}
		s.appendCommand(mutationresult.CommandEvidence{InputSHA256: hashText([]byte(input)), InvocationSHA256: hex.EncodeToString(sudo.Command.InvocationDigest[:]), Mode: string(mode), Execution: string(report.Execution), Reason: failureReason(e), ExitStatus: report.ExitStatus, Complete: report.Complete, StartedAt: start, EndedAt: time.Now().UTC()})
	}
	if e != nil {
		return refuse(e)
	}
	if !report.Complete || report.ExitStatus == nil || report.Execution != owssh.ExecutionEstablished {
		return refuse(owssh.ErrExecutionNotEstablished)
	}
	return &kensaapi.CommandResult{ExitCode: *report.ExitStatus, Stdout: strings.TrimSuffix(string(report.Stdout), "\n"), Stderr: strings.TrimSuffix(string(report.Stderr), "\n"), Duration: time.Since(start)}, nil
}
func (s *operationState) plain(ctx context.Context, selection owssh.ManifestSelection, limits owssh.ExecutionLimits, mode string) (owssh.CommandReport, error) {
	w, e := s.budget.CommandWindow()
	if e != nil {
		return owssh.CommandReport{}, e
	}
	start := time.Now().UTC()
	r, e := s.client.RunPlain(ctx, selection, limits, w)
	descriptor, _ := json.Marshal(struct {
		Selection owssh.ManifestSelection
		Limits    owssh.ExecutionLimits
		Origin    credprotect.ObservationProvenance
		Mode      string
	}{selection, limits, s.origin.Provenance(), mode})
	s.appendCommand(mutationresult.CommandEvidence{InputSHA256: hashText(selection.InputCommand), InvocationSHA256: hashText(descriptor), Mode: mode, Execution: string(r.Execution), Reason: failureReason(e), ExitStatus: r.ExitStatus, Complete: r.Complete, StartedAt: start, EndedAt: time.Now().UTC()})
	return r, e
}
func (s *operationState) appendCommand(v mutationresult.CommandEvidence) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.report.Commands) >= 4096 {
		s.cause = errors.Join(s.cause, ErrEvidenceUnavailable)
		return
	}
	v.Ordinal = len(s.report.Commands)
	if v.ExitStatus != nil {
		code := *v.ExitStatus
		v.ExitStatus = &code
	}
	s.report.Commands = append(s.report.Commands, v)
}
func (s *operationState) sealReport() {
	s.mu.Lock()
	defer s.mu.Unlock()
	remote := s.transportClosed && len(s.report.Commands) > 0
	for _, c := range s.report.Commands {
		remote = remote && c.Complete && c.ExitStatus != nil && c.Execution == string(owssh.ExecutionEstablished)
	}
	recorded := len(s.report.Settlements) > 0
	for _, leg := range s.report.Settlements {
		recorded = recorded && leg.Recorded && leg.Released && !leg.Late && !leg.Overridden
	}
	s.report.RemoteComplete = remote
	s.report.RecordingComplete = recorded
}

func (s *operationState) watchGuard() {
	s.tasks.Add(1)
	go func() {
		defer s.tasks.Done()
		select {
		case <-s.work.Done():
			return
		case <-s.guard.Done():
			s.latch(ErrGuardLost)
			s.cancel()
			s.latch(s.closeTransport())
		}
	}()
}
