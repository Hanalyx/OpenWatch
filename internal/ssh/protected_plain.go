package ssh

import (
	"context"
	"errors"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	cryptossh "golang.org/x/crypto/ssh"
)

// RunPlain uses a reviewed exact nonprivileged entry, no supplied stdin and the
// same exclusive lease as sudo. Production entries remain empty until wiring.
func (c *ProtectedClient) RunPlain(ctx context.Context, selection ManifestSelection, limits ExecutionLimits, w credprotect.AdmissionWindow) (CommandReport, error) {
	if c != nil && c.budget != nil {
		original, err := c.budget.Window()
		if err != nil {
			return CommandReport{}, ownedError(err)
		}
		w = original
	}
	result := CommandReport{Execution: ExecutionNotStarted}
	release, e := c.acquire(ctx, w)
	if e != nil {
		return result, e
	}
	defer release()
	entry, e := c.plain.lookup(selection, limits)
	if e != nil {
		return result, ownedError(e)
	}
	return c.runPlainExact(ctx, entry.command, limits, w, false)
}

// runPlainExact runs command on a fresh session with no stdin, under the
// lease the caller holds. With allowCap, a command whose only defect is output
// past its limit keeps the transport open and returns ErrOutputCapped with
// its execution established; only a scan read passes allowCap.
func (c *ProtectedClient) runPlainExact(ctx context.Context, command string, limits ExecutionLimits, w credprotect.AdmissionWindow, allowCap bool) (CommandReport, error) {
	result := CommandReport{Execution: ExecutionNotStarted}
	admit, stop, e := w.AdmissionContext(ctx)
	if e != nil {
		return result, ownedError(e)
	}
	defer stop()
	if e = c.deps.Store.CheckAccount(admit, c.account); e != nil {
		return result, ownedError(e)
	}
	work, done, e := w.WorkContext(ctx)
	if e != nil {
		return result, ownedError(e)
	}
	defer done()
	timeout, e := executionTimeout(limits.TimeoutMillis)
	if e != nil {
		return result, ownedError(e)
	}
	mutation := false
	switch c.budget.(type) {
	case mutationOwnedBudget, *credprotect.MutationBudget:
		mutation = true
	}
	execution, cancel := context.WithCancel(work)
	if !mutation {
		cancel()
		execution, cancel = context.WithTimeout(work, timeout)
	}
	defer cancel()
	if e = w.CheckStart(execution); e != nil {
		return result, ownedError(e)
	}
	stopped := context.AfterFunc(execution, func() { _ = c.Close() })
	defer stopped()
	session, e := c.raw.NewSession()
	if e != nil {
		_ = c.Close()
		return result, ownedError(errors.Join(ErrExecutionNotEstablished, e))
	}
	defer func() { _ = session.Close() }()
	stdout := sudoCapture{limit: int(limits.StdoutBytes)}
	stderr := sudoCapture{limit: int(limits.StderrBytes)}
	session.Stdout = &stdout
	session.Stderr = &stderr
	if mutation {
		timed, stopTimer := context.WithTimeout(execution, timeout)
		execution = timed
		defer stopTimer()
		closeTimed := context.AfterFunc(execution, func() { _ = c.Close() })
		defer closeTimed()
	}
	if e = w.CheckStart(execution); e != nil {
		return result, ownedError(e)
	}
	// Nil stdin is EOF. There is no API for secret-bearing caller input.
	result.Execution = ExecutionNotEstablished
	if e = session.Start(command); e != nil {
		_ = c.Close()
		return result, ownedError(errors.Join(ErrExecutionNotEstablished, e))
	}
	e = session.Wait()
	result.Stdout = stdout.data
	result.Stderr = stderr.data
	var status *cryptossh.ExitError
	if e == nil {
		n := 0
		result.ExitStatus = &n
		result.Complete = true
	} else if errors.As(e, &status) && status.Signal() == "" {
		n := status.ExitStatus()
		result.ExitStatus = &n
		result.Complete = true
	}
	capped := false
	if (stdout.truncated || stderr.truncated) && allowCap && result.Complete && execution.Err() == nil {
		capped = true
	} else if stdout.truncated || stderr.truncated || execution.Err() != nil {
		result.Complete = false
	}
	if result.Complete {
		if _, _, probe := c.raw.SendRequest("keepalive@openssh.com", true, nil); probe != nil {
			result.Complete = false
			e = probe
		}
	}
	if !result.Complete {
		_ = c.Close()
		return result, ownedError(errors.Join(ErrExecutionNotEstablished, e, execution.Err()))
	}
	result.Execution = ExecutionEstablished
	if capped {
		return result, ErrOutputCapped
	}
	return result, nil
}
