package ssh

import (
	"context"
	"errors"
	"io"
	"net"

	cryptossh "golang.org/x/crypto/ssh"
)

// TransportFailure identifies a failed connection or interrupted exchange from
// typed causes. It does not classify cached command denial, output truncation,
// prelaunch admission waits or missing profiles as network failure. Callers
// must separately honor cancellation of their outer operation context.
func TransportFailure(err error) bool {
	if errors.Is(err, ErrConnect) || errors.Is(err, ErrDialTimeout) {
		return true
	}
	if !errors.Is(err, ErrExecutionNotEstablished) || errors.Is(err, ErrProtected) {
		return false
	}
	var network net.Error
	var missing *cryptossh.ExitMissingError
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) || errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) || errors.As(err, &network) || errors.As(err, &missing)
}
