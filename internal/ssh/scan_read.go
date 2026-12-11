package ssh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// ErrOutputCapped is a scan command that ran and exited, whose output passed
// its limit. The transport stays open; the caller decides what the truncated
// observation may affect.
var ErrOutputCapped = errors.New("ssh: scan command output exceeded its limit")

// ScanReadMode is how a scan command reaches root. There is no password mode.
type ScanReadMode uint8

const (
	// ScanReadRoot runs the input directly on a root login.
	ScanReadRoot ScanReadMode = iota + 1
	// ScanReadCachedSudo runs the input in the marker shell form under sudo -n.
	ScanReadCachedSudo
)

// Scan read bounds. The timeout is the scan ceiling; the caller passes what
// remains of its work budget. The stdout bound is the most a caller may ask
// for, not the cap a scan uses.
const (
	scanReadInputMax     = 64 << 10
	scanReadTimeoutMax   = 600000
	scanReadStdoutMax    = 16 << 20
	scanReadStderrMax    = 1 << 20
	scanReadManifest     = "openwatch/kensa-scan"
	scanReadVersion      = "1"
	scanReadConsumer     = "kensa"
	scanReadOperation    = "scan-unreviewed"
	scanReadExit         = "negative_as_data"
	scanReadScriptZero   = "ow-command"
	scanReadPinnedSource = "kensa"
)

func validScanRead(mode ScanReadMode, input []byte, l ExecutionLimits) bool {
	if mode != ScanReadRoot && mode != ScanReadCachedSudo {
		return false
	}
	if len(input) == 0 || len(input) > scanReadInputMax || !utf8.Valid(input) || slices.Contains(input, 0) {
		return false
	}
	return validExecutionLimits(l) && l.TimeoutMillis <= scanReadTimeoutMax && l.StdoutBytes <= scanReadStdoutMax && l.StderrBytes <= scanReadStderrMax
}

// scanReadInvocation is a scan command's sudo form. It is not a
// SudoInvocation: the catalog's resolve and check functions cannot accept it,
// and it carries no password mode.
type scanReadInvocation struct{ data invocationData }

// scanReadData builds the cached shell form a catalog entry would use, with
// fixed scan identity: the entry id is the input's SHA-256 and the pin is the
// locked Kensa source. The text has no password mode, stdin or prompt.
func scanReadData(account credprotect.AccountSnapshot, pin string, input []byte, l ExecutionLimits) (scanReadInvocation, error) {
	if pin == "" {
		return scanReadInvocation{}, ErrManifest
	}
	sum := sha256.Sum256(input)
	ip, port := account.Endpoint()
	d := invocationData{text: [29]string{"command", scanReadManifest, scanReadVersion, hex.EncodeToString(sum[:]), pin, scanReadConsumer, scanReadOperation, scanReadExit, account.HostID().String(), account.Username(), "root", ip.Unmap().String(), string(CommandCached), "shell", "/usr/bin/sudo", "sudo-argv/v1", "posix-single-quote/v1", "posix-sh-exec/v1", "inherit-login-env/v1", "login-home/v1", "no-pty/v1", "eof/v1", "hex128-lower/v1", "", "marker-argv/v1", "/bin/sh", invocationWrapper, string(input), scanReadScriptZero}, flags: []string{"-n", "-u", "root", "--"}, port: uint32(port), limits: l}
	if _, err := canonicalInvocation(d); err != nil {
		return scanReadInvocation{}, err
	}
	return scanReadInvocation{data: d}, nil
}

// cachedExchange runs a scan command under sudo -n. It has no password
// parameter: its secret callback refuses, and the exchange never opens a
// prompt because the invocation has no password mode.
func cachedExchange(ctx context.Context, c *ProtectedClient, i scanReadInvocation, w *credprotect.AdmissionWindow) (*sudoExchange, error) {
	return invocationExecCapture(ctx, c.raw, i.data, false, false, w, func(context.Context) (string, error) { return "", ErrInvalidInvocation }, true)
}

func (c *ProtectedClient) kensaPin() string {
	if c.sudo == nil || c.sudo.catalog == nil {
		return ""
	}
	for _, s := range c.sudo.catalog.lock.Sources {
		if s.Kind == scanReadPinnedSource {
			return s.Pin
		}
	}
	return ""
}

// RunScanRead runs one of Kensa's rendered scan inputs on a kensa_scan
// connection without catalog admission. It never reserves, fences or writes a
// password, and refuses before the lease unless this client was connected for
// a scan with a read budget.
func (c *ProtectedClient) RunScanRead(ctx context.Context, mode ScanReadMode, input []byte, limits ExecutionLimits, w credprotect.AdmissionWindow) (CommandReport, error) {
	result := CommandReport{Execution: ExecutionNotStarted}
	if c == nil || !c.scanRead || c.use != General || ctx == nil {
		return result, credprotect.ErrInvalid
	}
	if b, ok := c.budget.(*credprotect.ReadBudget); !ok || b == nil {
		return result, credprotect.ErrInvalid
	}
	if !validScanRead(mode, input, limits) {
		return result, credprotect.ErrInvalid
	}
	original, e := c.budget.Window()
	if e != nil {
		return result, ownedError(e)
	}
	w = original
	release, e := c.acquire(ctx, w)
	if e != nil {
		return result, e
	}
	defer release()
	if mode == ScanReadRoot {
		return c.runPlainExact(ctx, string(input), limits, w, true)
	}
	invocation, e := scanReadData(c.account, c.kensaPin(), input, limits)
	if e != nil {
		return result, ownedError(e)
	}
	admit, stop, e := w.AdmissionContext(ctx)
	if e != nil {
		return result, ownedError(e)
	}
	defer stop()
	if e = c.sudo.checkAccount(admit); e != nil {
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
	execution, cancel := context.WithTimeout(work, timeout)
	defer cancel()
	if e = w.CheckStart(execution); e != nil {
		return result, ownedError(e)
	}
	x, e := cachedExchange(execution, c, invocation, &w)
	stderr := x.prompt.capture.data
	if x.started() {
		// The wrapper's start line carries a random nonce; it is not the
		// command's output.
		stderr = bytes.Replace(stderr, []byte(x.marker), nil, 1)
	}
	report := SudoExecutionResult{Execution: ExecutionNotStarted, Stdout: x.out.data, Stderr: stderr, Complete: x.complete}
	if x.exit >= 0 {
		status := x.exit
		report.ExitStatus = &status
	}
	if x.invoked {
		report.Execution = ExecutionNotEstablished
		if x.complete && (x.exit == 0 || x.started()) {
			report.Execution = ExecutionEstablished
		}
	}
	result = CommandReport{Stdout: report.Stdout, Stderr: report.Stderr, ExitStatus: report.ExitStatus, Complete: report.Complete, Execution: report.Execution}
	switch {
	case report.Execution == ExecutionEstablished && x.capped:
		// Not a refusal and not a transport failure: the caller decides.
		return result, ErrOutputCapped
	case report.Execution == ExecutionEstablished:
		e = nil
	case !x.invoked:
	default:
		if refused := cachedSudoRefusal(x, false); refused != nil {
			e = errors.Join(ErrExecutionNotEstablished, refused, e)
		} else {
			e = errors.Join(ErrExecutionNotEstablished, e)
		}
	}
	return result, c.completedSudo(ctx, report, e)
}
