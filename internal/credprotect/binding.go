package credprotect

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/Hanalyx/openwatch/internal/credprotect/fingerprint"
	"github.com/google/uuid"
)

type recordedBinding struct {
	version          int
	account          AccountSnapshot
	root, hostRecord uuid.UUID
	keyring          fingerprint.Snapshot
}

func readBinding(ctx context.Context, q Reader, id uuid.UUID) (recordedBinding, error) {
	var b recordedBinding
	var ip string
	var port int
	var digest []byte
	err := q.QueryRow(ctx, `SELECT COALESCE(binding_version,0),
  COALESCE(bound_host_id,'00000000-0000-0000-0000-000000000000'::uuid),
  COALESCE(bound_credential_id,'00000000-0000-0000-0000-000000000000'::uuid),
  COALESCE(bound_hostname,''),COALESCE(host(bound_ip),''),COALESCE(bound_port,0),COALESCE(bound_login,''),
  COALESCE(bound_host_revision,0),COALESCE(bound_credential_revision,0),
  COALESCE(bound_root_id,'00000000-0000-0000-0000-000000000000'::uuid),
  COALESCE(bound_host_record_id,'00000000-0000-0000-0000-000000000000'::uuid),
  COALESCE(bound_keyring_generation,0),bound_keyring_digest FROM credprotect_submissions WHERE id=$1`, id).Scan(
		&b.version, &b.account.host, &b.account.credential, &b.account.hostname, &ip, &port, &b.account.username,
		&b.account.hostRevision, &b.account.credentialRevision, &b.root, &b.hostRecord, &b.keyring.Generation, &digest)
	if err != nil {
		return b, err
	}
	if b.version == 0 {
		return b, nil
	}
	b.account.ip, err = netip.ParseAddr(ip)
	if err != nil {
		return b, ErrAccountBindingMissing
	}
	b.account.ip = b.account.ip.Unmap()
	if port < 1 || port > 65535 {
		return b, ErrAccountBindingMissing
	}
	b.account.port = uint16(port)
	b.account.sealed = true
	if b.version != 1 || !b.account.valid() || b.root == uuid.Nil {
		return b, ErrAccountBindingMissing
	}
	if digest != nil {
		if len(digest) != 32 {
			return b, ErrAccountBindingMissing
		}
		copy(b.keyring.Digest[:], digest)
	}
	return b, nil
}
func compareBinding(b recordedBinding, r submissionRow, p PreparedAuthentication) error {
	if b.version == 0 {
		return fmt.Errorf("%w: %w", ErrFenceRefused, ErrAccountBindingMissing)
	}
	if !p.valid() {
		return fmt.Errorf("%w: %w", ErrFenceRefused, ErrInvalid)
	}
	if b.account != p.Account() || r.hostID == nil || r.credentialID == nil || *r.hostID != b.account.host || *r.credentialID != b.account.credential || normalizeUsername(b.account.username) != r.username || b.keyring != p.value.secret.Keyring || !p.value.secret.Same(r.secret) {
		return fmt.Errorf("%w: %w", ErrFenceRefused, ErrAccountSnapshotChanged)
	}
	return nil
}
