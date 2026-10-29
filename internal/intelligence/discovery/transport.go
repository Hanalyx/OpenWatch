package discovery

import "github.com/Hanalyx/openwatch/internal/connprofile"

// observations carries diagnostic hints to the origin-checked save.
// No credential, raw client or caller-selected command crosses this boundary.
type observations struct {
	sshAuth connprofile.SSHAuthMethod
	sudo    connprofile.SudoMode
}
