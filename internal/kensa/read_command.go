package kensa

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"time"

	kensaapi "github.com/Hanalyx/kensa/api"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

func (t *readTransport) Run(ctx context.Context, input string) (returned *kensaapi.CommandResult, resultErr error) {
	if t == nil || t.op == nil || t.op.state == nil || ctx == nil {
		return nil, credprotect.ErrInvalid
	}
	s := t.op.state
	refuse := func(e error) (*kensaapi.CommandResult, error) { s.latch(e); return nil, e }
	s.mu.Lock()
	if s.cause != nil {
		e := s.cause
		s.mu.Unlock()
		return nil, e
	}
	if s.finishing || s.closed || s.transportClosed || s.client == nil {
		s.mu.Unlock()
		return refuse(credprotect.ErrInvalid)
	}
	s.tasks.Add(1)
	s.mu.Unlock()
	defer s.tasks.Done()
	waiting := time.Now()
	held, diagnosed := false, false
	defer func() {
		if !diagnosed {
			// Join the preceding command before appending this unstarted refusal.
			// Its cancellation is already latched and stops all later transmission.
			if !held {
				<-s.commandGate
				held = true
			}
			v := ReadCommandEvidence{InputSHA256: readHash([]byte(input)), Mode: "queued", WaitNanos: time.Since(waiting).Nanoseconds(), Execution: owssh.ExecutionNotStarted, Reason: readReason(resultErr)}
			if le := s.appendEvidence(v); le != nil {
				s.latch(le)
				returned = nil
				resultErr = errors.Join(resultErr, le)
			}
		}
		if held {
			s.commandGate <- struct{}{}
		}
	}()
	work, cancel, stop := readContext(s.work, ctx)
	defer func() { stop(); cancel() }()
	if e := ctx.Err(); e != nil {
		return refuse(e)
	}
	select {
	case <-work.Done():
		return refuse(work.Err())
	case <-s.commandGate:
		held = true
	}
	s.mu.Lock()
	previous := s.cause
	s.mu.Unlock()
	if previous != nil {
		return nil, previous
	}
	if e := work.Err(); e != nil {
		return refuse(e)
	}
	if e := s.ledgerRoom(); e != nil {
		return refuse(e)
	}
	if s.request.Kind == ScanRead {
		// Scans run Kensa's commands without the reviewed catalog. runScan
		// records its own evidence.
		diagnosed = true
		return t.runScan(work, input, waiting)
	}
	kind := owssh.KensaScan
	if s.request.Kind == PreviewRead {
		kind = owssh.KensaPreview
	}
	intent := owssh.KensaReadIntent{Kind: kind, RuleID: s.request.RuleID}
	selection, limits, e := owssh.KensaReadSelection(intent, s.diagnostic.CorpusVariant, []byte(input))
	if e != nil {
		s.mu.Lock()
		s.diagnostic.Unsupported++
		s.mu.Unlock()
		failure := credprotect.NewAttemptFailure(credprotect.FailurePolicyRefused, e, nil)
		diagnosed = true
		ledgerErr := s.appendEvidence(ReadCommandEvidence{InputSHA256: readHash([]byte(input)), Mode: "refused", WaitNanos: time.Since(waiting).Nanoseconds(), Execution: owssh.ExecutionNotStarted, Reason: readReason(failure)})
		return refuse(errors.Join(failure, ledgerErr))
	}
	diagnosed = true
	v := ReadCommandEvidence{Entry: selection.EntryID, SourcePin: selection.SourcePin, InputSHA256: readHash([]byte(input)), Mode: "unselected", WaitNanos: time.Since(waiting).Nanoseconds(), Execution: owssh.ExecutionNotStarted}
	defer func() {
		if resultErr != nil {
			v.Reason = readReason(resultErr)
		}
		if ledgerErr := s.appendEvidence(v); ledgerErr != nil {
			s.latch(ledgerErr)
			returned = nil
			resultErr = errors.Join(resultErr, ledgerErr)
		}
	}()
	if !s.uidKnown {
		uidSelection, uidLimits, e := owssh.KensaIdentitySelection()
		if e != nil {
			return refuse(e)
		}
		window, e := s.budget.Window()
		if e != nil {
			return refuse(e)
		}
		uid, e := s.client.RunPlain(work, uidSelection, uidLimits, window)
		v := ReadCommandEvidence{Entry: uidSelection.EntryID, SourcePin: uidSelection.SourcePin, InputSHA256: readHash(uidSelection.InputCommand), Mode: "identity", WaitNanos: time.Since(waiting).Nanoseconds()}
		evidenceResult(&v, uid, e)
		s.mu.Lock()
		s.diagnostic.Commands++
		s.diagnostic.Supported++
		s.mu.Unlock()
		if le := s.appendEvidence(v); le != nil {
			return refuse(errors.Join(le, e))
		}
		if e != nil {
			return refuse(e)
		}
		if !uid.Complete || uid.ExitStatus == nil || *uid.ExitStatus != 0 || uid.Execution != owssh.ExecutionEstablished {
			return refuse(owssh.ErrExecutionNotEstablished)
		}
		value := strings.TrimSpace(string(uid.Stdout))
		n, e := strconv.ParseUint(value, 10, 32)
		if e != nil || value == "" {
			return refuse(owssh.ErrExecutionNotEstablished)
		}
		s.uidKnown = true
		s.root = n == 0
	}
	if e = s.ledgerRoom(); e != nil {
		return refuse(e)
	}
	if s.root {
		intent.Root = true
		selection, limits, e = owssh.KensaReadSelection(intent, s.diagnostic.CorpusVariant, []byte(input))
		if e != nil {
			return refuse(e)
		}
	}
	window, e := s.budget.Window()
	if e != nil {
		return refuse(e)
	}
	v.Entry = selection.EntryID
	v.SourcePin = selection.SourcePin
	var report owssh.CommandReport
	start := time.Now()
	if s.root {
		v.Mode = "root"
		report, e = s.client.RunPlain(work, selection, limits, window)
	} else {
		policy, pe := s.owner.deps.Policy.LoadSecurity(work)
		mode, me := s.client.InventorySudoMode(work, selection, limits, window, pe == nil && policy.AllowCredentialSudoPassword)
		if me != nil {
			return refuse(me)
		}
		v.Mode = string(mode)
		var sudo owssh.ProtectedSudoResult
		sudo, e = s.client.RunSudo(work, selection, mode, limits, window)
		report = owssh.CommandReport{Stdout: sudo.Command.Stdout, Stderr: sudo.Command.Stderr, ExitStatus: sudo.Command.ExitStatus, Complete: sudo.Command.Complete, Execution: sudo.Command.Execution}
		attempt := readAttempt(sudo.Command.Attempt, e)
		v.Attempt = &attempt
		s.mu.Lock()
		if sudo.Command.Attempt.Reserved {
			s.diagnostic.Attempts++
		}
		if sudo.Command.PasswordSent {
			s.diagnostic.PasswordWrites++
		}
		if sudo.Verification != nil {
			verification := readAttempt(sudo.Verification.Attempt, e)
			v.Verification = &verification
			if sudo.Verification.Attempt.Reserved {
				s.diagnostic.Attempts++
			}
			if sudo.Verification.PasswordSent {
				s.diagnostic.PasswordWrites++
			}
		}
		s.mu.Unlock()
	}
	elapsed := time.Since(start)
	evidenceResult(&v, report, e)
	s.mu.Lock()
	s.diagnostic.Commands++
	s.diagnostic.Supported++
	s.mu.Unlock()
	if e != nil {
		return refuse(e)
	}
	if !report.Complete || report.ExitStatus == nil || report.Execution != owssh.ExecutionEstablished {
		return refuse(owssh.ErrExecutionNotEstablished)
	}
	return &kensaapi.CommandResult{ExitCode: *report.ExitStatus, Stdout: strings.TrimSuffix(string(report.Stdout), "\n"), Stderr: strings.TrimSuffix(string(report.Stderr), "\n"), Duration: elapsed}, nil
}

// scanReadLimits bounds one scan command: the remaining work budget, the scan
// stdout cap and 1 MiB of stderr.
func scanReadLimits(work context.Context) owssh.ExecutionLimits {
	timeout := uint64(600000)
	if deadline, ok := work.Deadline(); ok {
		switch left := time.Until(deadline).Milliseconds(); {
		case left < 1:
			timeout = 1
		case left < 600000:
			timeout = uint64(left)
		}
	}
	return owssh.ExecutionLimits{TimeoutMillis: timeout, StdoutBytes: scanReadStdoutCap, StderrBytes: 1 << 20}
}

// runScan runs one scan input. The identity probe stays the catalog's entry;
// every other input runs as root or under sudo -n, never with a password. An
// output past the cap returns ErrScanOutputCap without latching; every other
// failure latches the scan.
func (t *readTransport) runScan(work context.Context, input string, waiting time.Time) (*kensaapi.CommandResult, error) {
	s := t.op.state
	refuse := func(e error) (*kensaapi.CommandResult, error) { s.latch(e); return nil, e }
	if !s.uidKnown {
		uidSelection, uidLimits, e := owssh.KensaIdentitySelection()
		if e != nil {
			return refuse(e)
		}
		window, e := s.budget.Window()
		if e != nil {
			return refuse(e)
		}
		uid, e := s.client.RunPlain(work, uidSelection, uidLimits, window)
		v := ReadCommandEvidence{Entry: uidSelection.EntryID, SourcePin: uidSelection.SourcePin, InputSHA256: readHash(uidSelection.InputCommand), Mode: "identity", WaitNanos: time.Since(waiting).Nanoseconds()}
		evidenceResult(&v, uid, e)
		rec := newScanLedgerRecord(scanModeIdentity, uidSelection.InputCommand, uid)
		s.mu.Lock()
		s.diagnostic.Commands++
		s.diagnostic.Supported++
		s.mu.Unlock()
		if le := s.appendScanEvidence(v, &rec); le != nil {
			return refuse(errors.Join(le, e))
		}
		if e != nil {
			return refuse(e)
		}
		if !uid.Complete || uid.ExitStatus == nil || *uid.ExitStatus != 0 || uid.Execution != owssh.ExecutionEstablished {
			return refuse(owssh.ErrExecutionNotEstablished)
		}
		value := strings.TrimSpace(string(uid.Stdout))
		n, e := strconv.ParseUint(value, 10, 32)
		if e != nil || value == "" {
			return refuse(owssh.ErrExecutionNotEstablished)
		}
		s.uidKnown = true
		s.root = n == 0
	}
	window, e := s.budget.Window()
	if e != nil {
		return refuse(e)
	}
	mode, code, text := owssh.ScanReadCachedSudo, scanModeCached, string(owssh.CommandCached)
	if s.root {
		mode, code, text = owssh.ScanReadRoot, scanModeRoot, "root"
	}
	v := ReadCommandEvidence{InputSHA256: readHash([]byte(input)), Mode: text, WaitNanos: time.Since(waiting).Nanoseconds()}
	start := time.Now()
	report, e := s.client.RunScanRead(work, mode, []byte(input), scanReadLimits(work), window)
	elapsed := time.Since(start)
	evidenceResult(&v, report, e)
	rec := newScanLedgerRecord(code, []byte(input), report)
	s.mu.Lock()
	s.diagnostic.Commands++
	s.diagnostic.Supported++
	s.mu.Unlock()
	if errors.Is(e, owssh.ErrOutputCapped) && report.Execution == owssh.ExecutionEstablished {
		v.Reason = readReason(ErrScanOutputCap)
		s.mu.Lock()
		if s.capped == nil {
			s.capped = map[string]bool{}
		}
		s.capped[v.InputSHA256] = true
		s.mu.Unlock()
		if le := s.appendScanEvidence(v, &rec); le != nil {
			return refuse(le)
		}
		return nil, ErrScanOutputCap
	}
	if le := s.appendScanEvidence(v, &rec); le != nil {
		return refuse(errors.Join(le, e))
	}
	if e != nil {
		return refuse(e)
	}
	if !report.Complete || report.ExitStatus == nil || report.Execution != owssh.ExecutionEstablished {
		return refuse(owssh.ErrExecutionNotEstablished)
	}
	return &kensaapi.CommandResult{ExitCode: *report.ExitStatus, Stdout: strings.TrimSuffix(string(report.Stdout), "\n"), Stderr: strings.TrimSuffix(string(report.Stderr), "\n"), Duration: elapsed}, nil
}
