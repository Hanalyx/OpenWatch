package ssh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/Hanalyx/openwatch/internal/credprotect"
	cryptossh "golang.org/x/crypto/ssh"
)

func invocationExec(ctx context.Context, client *cryptossh.Client, d invocationData, password, verify bool, secret func() (string, error)) (*sudoExchange, error) {
	return invocationExecWithStart(ctx, client, d, password, verify, nil, secret)
}

func invocationExecWithStart(ctx context.Context, client *cryptossh.Client, d invocationData, password, verify bool, window *credprotect.AdmissionWindow, secret func() (string, error)) (*sudoExchange, error) {
	return invocationExecWithSecretContext(ctx, client, d, password, verify, window, func(context.Context) (string, error) { return secret() })
}
func invocationExecWithSecretContext(ctx context.Context, client *cryptossh.Client, d invocationData, password, verify bool, window *credprotect.AdmissionWindow, secret func(context.Context) (string, error)) (*sudoExchange, error) {
	return invocationExecCapture(ctx, client, d, password, verify, window, secret, false)
}

// invocationExecCapture is the exchange. With allowCap, an exchange whose only
// defect is output past its limit stays complete, keeps the transport open and
// is marked capped: the exit status arrived, both streams drained to EOF and
// the transport answered. Only a scan read passes allowCap; it never sends a
// password.
func invocationExecCapture(ctx context.Context, client *cryptossh.Client, d invocationData, password, verify bool, window *credprotect.AdmissionWindow, secret func(context.Context) (string, error), allowCap bool) (*sudoExchange, error) {
	if allowCap && (password || verify) {
		return &sudoExchange{exit: -1}, ErrInvalidInvocation
	}
	x := &sudoExchange{out: sudoCapture{limit: int(d.limits.StdoutBytes)}, exit: -1, verifiedOnly: verify}
	x.prompt.capture.limit = int(d.limits.StderrBytes)
	nonce := ""
	var err error
	if d.text[22] != "none" {
		nonce, err = sudoNonce()
		if err != nil {
			return x, err
		}
	}
	flags := slices.Clone(d.flags)
	if password {
		x.prompt.token = "OWPROMPT-" + nonce + ":"
		flags[3] = x.prompt.token
	}
	args := append([]string{d.text[14]}, flags...)
	switch d.text[13] {
	case "direct":
		args = append(args, d.text[23])
		args = append(args, d.args...)
	case "shell":
		x.marker = "OWEXEC-" + nonce + "\n"
		args = append(args, d.text[25], "-c", d.text[26], "ow-exec", nonce, d.text[27], d.text[28])
		args = append(args, d.args...)
	case "none":
		if !verify {
			return x, ErrInvalidInvocation
		}
	default:
		return x, ErrInvalidInvocation
	}
	if window != nil {
		if err := window.CheckStart(ctx); err != nil {
			return x, err
		}
	}
	// A failed launch can still leave remote work unresolved. Close the owned
	// transport before returning whenever terminal capture is not complete.
	// Do not rely on the context callback after its deferred stop removes it.
	defer func() {
		if !x.complete {
			_ = client.Close()
		}
	}()
	stop := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer stop()
	if err := ctx.Err(); err != nil {
		return x, err
	}
	session, err := client.NewSession()
	if err != nil {
		return x, err
	}
	defer func() { _ = session.Close() }()
	stdin, err := session.StdinPipe()
	if err != nil {
		return x, err
	}
	defer func() { _ = stdin.Close() }()
	x.prompt.stdin = stdin
	x.prompt.secret = func() (string, error) { return secret(ctx) }
	x.prompt.abort = func() { _ = client.Close() }
	stdout, err := session.StdoutPipe()
	if err != nil {
		return x, err
	}
	stderr, err := session.StderrPipe()
	if err != nil {
		return x, err
	}
	if mutationLaunchClock(ctx) {
		timeout, e := executionTimeout(d.limits.TimeoutMillis)
		if e != nil {
			return x, e
		}
		bounded, cancel := context.WithTimeout(ctx, timeout)
		ctx = bounded
		defer cancel()
		stopExecution := context.AfterFunc(ctx, func() { _ = client.Close() })
		defer stopExecution()
	}
	if window != nil {
		if e := window.CheckStart(ctx); e != nil {
			return x, e
		}
	}
	x.invoked = true
	if err = session.Start(sudoArgv(args...)); err != nil {
		return x, err
	}
	if !password {
		_ = stdin.Close()
	}
	reads := make(chan error, 2)
	go func() { _, e := io.Copy(&x.out, stdout); reads <- e }()
	go func() { _, e := io.Copy(&x.prompt, stderr); reads <- e }()
	err = session.Wait()
	readErr := errors.Join(<-reads, <-reads)
	var status *cryptossh.ExitError
	switch {
	case err == nil:
		x.exit = 0
		x.complete = true
	case errors.As(err, &status):
		// ExitError may synthesize 128+signal without an exit-status packet.
		// Its public API does not expose the origin when a signal is present.
		// Keep that raw status unknown and preserve the typed error below.
		if status.Signal() == "" {
			x.exit = status.ExitStatus()
			x.complete = true
		}
	}
	truncated := x.out.truncated || x.prompt.capture.truncated
	if truncated && allowCap && x.complete {
		x.capped = true
		truncated = false
	}
	if truncated || x.prompt.err != nil || readErr != nil || ctx.Err() != nil {
		x.complete = false
		x.capped = false
	}
	if x.complete {
		if _, _, e := client.SendRequest("keepalive@openssh.com", true, nil); e != nil {
			x.complete = false
			x.capped = false
			return x, fmt.Errorf("ssh: confirm invocation transport: %w", e)
		}
	}
	if x.prompt.err != nil {
		return x, x.prompt.err
	}
	if readErr != nil {
		return x, readErr
	}
	if ctx.Err() != nil {
		return x, ctx.Err()
	}
	if !x.complete && err == nil {
		err = errors.New("ssh: incomplete invocation capture")
	}
	return x, err
}
