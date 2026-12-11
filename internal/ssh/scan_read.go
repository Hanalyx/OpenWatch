package ssh

import (
	"context"

	"github.com/Hanalyx/openwatch/internal/credprotect"
)

// ScanReadMode is how a scan command reaches root. There is no password mode.
type ScanReadMode uint8

const (
	// ScanReadRoot runs the input directly on a root login.
	ScanReadRoot ScanReadMode = iota + 1
	// ScanReadCachedSudo runs the input in the marker shell form under sudo -n.
	ScanReadCachedSudo
)

// RunScanRead runs one of Kensa's rendered scan inputs on a kensa_scan
// connection without catalog admission. It never reserves, fences or writes a
// password. Not implemented yet: it refuses every call.
func (c *ProtectedClient) RunScanRead(ctx context.Context, mode ScanReadMode, input []byte, limits ExecutionLimits, w credprotect.AdmissionWindow) (CommandReport, error) {
	return CommandReport{Execution: ExecutionNotStarted}, credprotect.ErrInvalid
}
