package protectedread

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/Hanalyx/openwatch/internal/connprofile"
	"github.com/Hanalyx/openwatch/internal/credprotect"
	owssh "github.com/Hanalyx/openwatch/internal/ssh"
)

// Observation retains execution evidence separately from a current fact.
// Parsers may accept only complete established output for their covered fields.
type Observation struct {
	Origin     credprotect.ObservationOrigin
	Command    CommandID
	Evaluation credprotect.ObservationEvaluation
	Reason     string
	AttemptAt  time.Time
	ObservedAt *time.Time
	Plain      *owssh.CommandReport
	Sudo       *owssh.ProtectedSudoResult
}

// Read executes one closed selection under the coordinator's original budget.
// An uncertain or refused command is never retried using another mode.
func (o *Operation) Read(ctx context.Context, id CommandID) (Observation, error) {
	observed := Observation{Command: id, Evaluation: credprotect.ObservationNotEvaluated, AttemptAt: time.Now()}
	refuse := func(err error) (Observation, error) { observed.Reason = Reason(err); return observed, err }
	if o == nil || o.client == nil || ctx == nil || o.request.Budget == nil || o.gate == nil || o.done == nil {
		return refuse(credprotect.ErrInvalid)
	}
	observed.Origin = o.request.Origin
	entry := commandEntry(o.request.Consumer, id)
	if entry == "" {
		return refuse(owssh.ErrManifest)
	}
	work, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(o.request.Budget.WorkContext(), cancel)
	defer func() { stop(); cancel() }()
	select {
	case <-work.Done():
		return refuse(work.Err())
	case <-o.done:
		return refuse(credprotect.ErrInvalid)
	case <-o.gate:
	}
	defer func() { o.gate <- struct{}{} }()
	select {
	case <-o.done:
		return refuse(credprotect.ErrInvalid)
	default:
	}
	selection, limits, privileged, err := owssh.SelectInventoryCommand(o.request.Consumer.name(), entry)
	if err != nil {
		return refuse(err)
	}
	// Limits participate in the descriptor digest. Retain the reviewed values;
	// narrow execution using the context so changing TimeoutSec cannot mint a
	// different command profile or renew the original admission window.
	action, finish := context.WithTimeout(work, o.request.NetworkTimeout)
	defer finish()
	window, err := o.request.Budget.Window()
	if err != nil {
		return refuse(err)
	}
	if privileged && o.request.Consumer != Liveness {
		if !o.uidKnown {
			uidSelection, uidLimits, _, e := owssh.SelectInventoryCommand(o.request.Consumer.name(), "effective-uid")
			if e != nil {
				return refuse(e)
			}
			uid, e := o.client.RunPlain(action, uidSelection, uidLimits, window)
			if e != nil {
				return refuse(e)
			}
			if !uid.Complete || uid.ExitStatus == nil || *uid.ExitStatus != 0 || uid.Execution != owssh.ExecutionEstablished {
				return refuse(owssh.ErrExecutionNotEstablished)
			}
			text := strings.TrimSpace(string(uid.Stdout))
			n, e := strconv.ParseUint(text, 10, 32)
			if e != nil || text == "" {
				return refuse(owssh.ErrExecutionNotEstablished)
			}
			o.uidKnown = true
			o.root = n == 0
			if o.root {
				o.sudoHint(connprofile.SudoRoot)
			}
		}
		if o.root {
			selection, limits, privileged, err = owssh.SelectInventoryCommand(o.request.Consumer.name(), entry+"-root")
			if err != nil || privileged {
				return refuse(owssh.ErrManifest)
			}
		}
	}
	if !privileged {
		result, e := o.client.RunPlain(action, selection, limits, window)
		if result.Execution != owssh.ExecutionNotStarted && result.Execution != "" {
			observed.Plain = &result
		}
		if e != nil {
			return refuse(e)
		}
		if !result.Complete || result.ExitStatus == nil || result.Execution != owssh.ExecutionEstablished {
			return refuse(owssh.ErrExecutionNotEstablished)
		}
	} else {
		mode := owssh.CommandCached
		if o.request.Consumer != Liveness {
			policy, e := o.policy.LoadSecurity(action)
			allowed := e == nil && policy.AllowCredentialSudoPassword
			mode, err = o.client.InventorySudoMode(action, selection, limits, window, allowed)
			if err != nil {
				return refuse(err)
			}
		}
		result, e := o.client.RunSudo(action, selection, mode, limits, window)
		if result.Verification != nil || result.Command.Execution != owssh.ExecutionNotStarted && result.Command.Execution != "" {
			observed.Sudo = &result
		}
		if e != nil {
			return refuse(e)
		}
		if !result.Command.Complete || result.Command.ExitStatus == nil || result.Command.Execution != owssh.ExecutionEstablished {
			return refuse(owssh.ErrExecutionNotEstablished)
		}
		if *result.Command.ExitStatus == 0 {
			if mode == owssh.CommandPassword {
				o.sudoHint(connprofile.SudoPassword)
			} else {
				o.sudoHint(connprofile.SudoNopasswd)
			}
		}
	}
	observed.Evaluation = credprotect.ObservationEvaluated
	now := time.Now()
	observed.ObservedAt = &now
	return observed, nil
}
