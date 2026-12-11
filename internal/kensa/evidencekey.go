// Kensa evidence signing key selection and checks (OW-106).
//
// Kensa v0.12.0 signs each remediation transaction's evidence envelope. It
// takes its key only from the KENSA_SIGNING_KEY environment variable, read
// when pkg/kensa composes the service, and when the variable is unset it
// generates a key pair in memory that is discarded when the process exits.
// Records signed that way can be verified only by someone who held that
// public key, and OpenWatch never wrote it anywhere.
//
// ResolveEvidenceKey picks the key OpenWatch must sign with, checks it the
// way Kensa will load it, and checks that its public key is kept where an
// operator can hand it to an auditor. ComposeWithEvidenceKey then hands the
// key to Kensa and confirms Kensa loaded that same key. There is no fallback
// to a generated key.
//
// Spec: system-kensa-evidence-key.
package kensa

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"unicode"
)

// KensaSigningKeyEnv is the variable Kensa reads its signing key path from.
const KensaSigningKeyEnv = "KENSA_SIGNING_KEY"

// Where the key path came from, for the startup log.
const (
	EvidenceKeySourceKensaEnv = "KENSA_SIGNING_KEY"
	EvidenceKeySourceConfig   = "config"
)

// Stable refusal codes (system-kensa-evidence-key C-02, C-03, C-04). They are
// written to audit detail and logs and must not change meaning.
const (
	EvidenceKeyNotConfigured = "evidence_key_not_configured"
	EvidenceKeyMissing       = "evidence_key_missing"
	EvidenceKeyUnreadable    = "evidence_key_unreadable"
	EvidenceKeyInsecureMode  = "evidence_key_insecure_mode"
	EvidenceKeyInvalid       = "evidence_key_invalid"
	EvidencePublicKeyMissing = "evidence_public_key_missing"
	EvidencePublicKeyInvalid = "evidence_public_key_invalid"
	// A key path or public key directory holding a control character. Such
	// a path cannot pass losslessly through the package scripts, and printed
	// in a message or log it could forge a line, so every reader refuses it.
	EvidenceKeyUnsupportedPath = "evidence_key_unsupported_path"
	// Other setup failures (C-04). Raw dependency errors go to logs only.
	RuleCorpusUnavailable = "rule_corpus_unavailable"
	EngineUnavailable     = "engine_unavailable"
	// Kensa's remediation store (its transaction log and rollback
	// pre-state) would not open. Its own code, because the operator's fix
	// is the store, not the engine (OW-114, api-remediation AC-28).
	KensaStoreUnavailable = "kensa_store_unavailable"
)

// Stable messages for the other setup failures.
const (
	RuleCorpusUnavailableMessage = "the Kensa rule corpus is not loaded on this server"
	EngineUnavailableMessage     = "the Kensa remediation engine could not start on this server"
	// Fixed text: Kensa's own error can name host paths and internals, so
	// it goes to the boot log only (UnavailableDetail), never here.
	KensaStoreUnavailableMessage = "the Kensa remediation store could not be opened on this server; " +
		"see docs/runbooks/KENSA_REMEDIATION_STORE.md"
)

// ErrNoEvidenceKey is matched by errors.Is for EvidenceKeyNotConfigured.
var ErrNoEvidenceKey = errors.New("no Kensa evidence signing key is configured")

// EvidenceKey is the selected, checked evidence signing key: public metadata
// only. The private key bytes never leave signer setup
// (ComposeWithEvidenceKey), so no formatting of this value can show them.
type EvidenceKey struct {
	// Path is the private key file Kensa will load.
	Path string
	// Source says which setting named Path.
	Source string
	// KeyID is the lowercase hex SHA-256 of the public key, as Kensa writes
	// it in signing_key_id.
	KeyID string
	// RetainedPublicKey is the kept public key file for KeyID.
	RetainedPublicKey string
}

// EvidenceKeyError is a refusal with a stable code. Message is safe to show
// an operator; Detail carries the underlying error for logs only.
type EvidenceKeyError struct {
	Code   string
	Path   string // private key file, when one was named
	KeyID  string // when the private key was readable
	Dir    string // public key directory, for public key refusals
	Detail string
}

// Message is the stable operator-facing text for the refusal.
func (e *EvidenceKeyError) Message() string {
	switch e.Code {
	case EvidenceKeyNotConfigured:
		return "no Kensa evidence signing key is configured"
	case EvidenceKeyMissing:
		return "the Kensa evidence signing key " + e.Path + " does not exist"
	case EvidenceKeyUnreadable:
		return "the Kensa evidence signing key " + e.Path + " cannot be read"
	case EvidenceKeyInsecureMode:
		if e.Detail == detailSymlink {
			return "the Kensa evidence signing key " + e.Path + " is a symlink; it must be the key file itself"
		}
		return "the Kensa evidence signing key " + e.Path + " is readable by group or others; it must be mode 0600"
	case EvidenceKeyInvalid:
		return "the Kensa evidence signing key " + e.Path + " is not an Ed25519 private key"
	case EvidencePublicKeyMissing:
		if e.Dir == "" {
			return "the public key for the Kensa evidence signing key " + e.Path + " (key ID " + e.KeyID + ") is not kept: no public key directory is configured"
		}
		return "the public key for the Kensa evidence signing key " + e.Path + " (key ID " + e.KeyID + ") is not in " + e.Dir
	case EvidencePublicKeyInvalid:
		return "the kept public key " + keptPublicFile(e.Dir, e.KeyID) + " is not the public key of the Kensa evidence signing key " + e.Path + " (key ID " + e.KeyID + ")"
	case EvidenceKeyUnsupportedPath:
		if e.Dir != "" {
			return "the Kensa evidence public key directory " + strconv.Quote(e.Dir) + " contains a control character; use a path without one"
		}
		return "the Kensa evidence signing key path " + strconv.Quote(e.Path) + " contains a control character; use a path without one"
	}
	return "the Kensa evidence signing key cannot be used"
}

// UnavailableNotice is the fixed text for a refusal code, for the
// remediation-failure notification (api-remediation AC-27). Every
// remediation:execute holder reads that notification, so it names no server
// path, key ID or directory; Message, with those, stays on the request's
// review note and the job's last_error for the operator who fixes it.
func UnavailableNotice(code string) string {
	switch code {
	case EvidenceKeyNotConfigured:
		return "no Kensa evidence signing key is configured"
	case EvidenceKeyMissing:
		return "the Kensa evidence signing key does not exist"
	case EvidenceKeyUnreadable:
		return "the Kensa evidence signing key cannot be read"
	case EvidenceKeyInsecureMode:
		return "the Kensa evidence signing key is not a private key file with mode 0600"
	case EvidenceKeyInvalid:
		return "the Kensa evidence signing key is not an Ed25519 private key"
	case EvidencePublicKeyMissing:
		return "the public key for the Kensa evidence signing key is not kept"
	case EvidencePublicKeyInvalid:
		return "the kept public key does not match the Kensa evidence signing key"
	case EvidenceKeyUnsupportedPath:
		return "a Kensa evidence key path contains a control character"
	case RuleCorpusUnavailable:
		return RuleCorpusUnavailableMessage
	case EngineUnavailable:
		return EngineUnavailableMessage
	case KensaStoreUnavailable:
		return KensaStoreUnavailableMessage
	}
	return unavailableNoticeFallback
}

// unavailableNoticeFallback is the notice for a code UnavailableNotice does
// not name.
const unavailableNoticeFallback = "remediation is unavailable on this server"

func (e *EvidenceKeyError) Error() string {
	if e.Detail == "" || e.Detail == detailSymlink {
		return e.Code + ": " + e.Message()
	}
	return e.Code + ": " + e.Message() + " (" + e.Detail + ")"
}

// Is lets errors.Is(err, ErrNoEvidenceKey) match the not-configured refusal.
func (e *EvidenceKeyError) Is(target error) bool {
	return target == ErrNoEvidenceKey && e.Code == EvidenceKeyNotConfigured
}

const detailSymlink = "symlink"

// SelectEvidenceKeyFile returns the key file OpenWatch must sign with,
// which setting named it, and the public key directory, each as the process
// will open it (C-01). KENSA_SIGNING_KEY from the environment wins, so a key
// an operator configured before OpenWatch provisioned one keeps signing;
// then configured, the [kensa] evidence_signing_key_file setting. Either may
// be empty, and an empty public key directory stays empty.
//
// A relative path gets the working directory (/var/lib/openwatch for the
// packaged service) put in front of it as is. It is never cleaned:
// filepath.Clean would drop "dir/.." before the kernel follows dir, and when
// dir is a symlink to another directory that names a different file, which
// could be another valid key.
//
// An effective path holding a control character, from the setting or from
// the working directory, is refused with EvidenceKeyUnsupportedPath (C-07),
// the same way for serve, the worker and the package scripts, which read
// these paths through `openwatch evidence-key paths`.
func SelectEvidenceKeyFile(getenv func(string) string, configured, publicDir string) (path, source, dir string, err error) {
	path, source = getenv(KensaSigningKeyEnv), EvidenceKeySourceKensaEnv
	if path == "" {
		path, source = configured, EvidenceKeySourceConfig
	}
	if path, err = asOpened(path); err != nil {
		return "", "", "", &EvidenceKeyError{Code: EvidenceKeyUnreadable, Path: path, Detail: err.Error()}
	}
	if dir, err = asOpened(publicDir); err != nil {
		return "", "", "", &EvidenceKeyError{Code: EvidenceKeyUnreadable, Path: path, Detail: err.Error()}
	}
	if hasControl(path) {
		return "", "", "", &EvidenceKeyError{Code: EvidenceKeyUnsupportedPath, Path: path}
	}
	if hasControl(dir) {
		return "", "", "", &EvidenceKeyError{Code: EvidenceKeyUnsupportedPath, Dir: dir}
	}
	return path, source, dir, nil
}

// asOpened returns p as an absolute path that names the same file the
// kernel would open for p in this working directory: the working directory,
// a slash and p, uncleaned. An empty or absolute p is returned unchanged.
func asOpened(p string) (string, error) {
	if p == "" || filepath.IsAbs(p) {
		return p, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return p, err
	}
	if strings.HasSuffix(wd, "/") {
		return wd + p, nil
	}
	return wd + "/" + p, nil
}

// keptPublicFile is <dir>/<key id>.pub, joined without cleaning dir, for
// the same reason as asOpened.
func keptPublicFile(dir, keyID string) string {
	if strings.HasSuffix(dir, "/") {
		return dir + keyID + ".pub"
	}
	return dir + "/" + keyID + ".pub"
}

func hasControl(s string) bool {
	return strings.IndexFunc(s, unicode.IsControl) >= 0
}

// ResolveEvidenceKey selects the evidence signing key and checks it
// (system-kensa-evidence-key C-01, C-02). Every refusal is an
// *EvidenceKeyError with a stable code. It returns public metadata only.
func ResolveEvidenceKey(getenv func(string) string, configured, publicDir string) (EvidenceKey, error) {
	key, _, err := resolveEvidenceKey(getenv, configured, publicDir)
	return key, err
}

// resolveEvidenceKey is ResolveEvidenceKey that also returns the private key
// file's bytes exactly as they were checked, for signer setup alone.
func resolveEvidenceKey(getenv func(string) string, configured, publicDir string) (EvidenceKey, []byte, error) {
	// The paths come back absolute, as they will be opened, so every
	// message, log line and evidence-key report names the file used.
	path, source, publicDir, err := SelectEvidenceKeyFile(getenv, configured, publicDir)
	if err != nil {
		return EvidenceKey{}, nil, err
	}
	if path == "" {
		return EvidenceKey{}, nil, &EvidenceKeyError{Code: EvidenceKeyNotConfigured}
	}
	raw, pub, err := loadEvidencePrivateKey(path)
	if err != nil {
		return EvidenceKey{}, nil, err
	}
	sum := sha256.Sum256(pub)
	keyID := hex.EncodeToString(sum[:])
	if publicDir == "" {
		return EvidenceKey{}, nil, &EvidenceKeyError{Code: EvidencePublicKeyMissing, Path: path, KeyID: keyID}
	}
	pubPath := keptPublicFile(publicDir, keyID)
	if err := checkKeptPublicKey(pubPath, pub); err != nil {
		code := EvidencePublicKeyInvalid
		if errors.Is(err, fs.ErrNotExist) {
			code = EvidencePublicKeyMissing
		}
		return EvidenceKey{}, nil, &EvidenceKeyError{Code: code, Path: path, KeyID: keyID, Dir: publicDir, Detail: err.Error()}
	}
	return EvidenceKey{Path: path, Source: source, KeyID: keyID, RetainedPublicKey: pubPath}, raw, nil
}

// maxKeyFile bounds a key file read. An Ed25519 PEM file is under 200 bytes.
const maxKeyFile = 64 << 10

// errKeySymlink reports that a key file path names a symlink.
var errKeySymlink = errors.New("a symlink")

// readKeyFile opens path once, without following a symlink and without
// blocking on a FIFO, and checks the open file's type before reading it, so
// the object that was checked is the object that was read. The returned
// FileInfo describes that same open file.
func readKeyFile(path string) ([]byte, fs.FileInfo, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, nil, errKeySymlink
		}
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, info, errors.New("not a regular file")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxKeyFile+1))
	if err != nil {
		return nil, info, err
	}
	if len(data) > maxKeyFile {
		return nil, info, errors.New("larger than a key file")
	}
	return data, info, nil
}

// pemSpace is the whitespace allowed around a key file's one PEM block.
const pemSpace = " \t\r\n"

// onePEMBlock decodes data as exactly one PEM block of type want, with only
// whitespace before and after it (C-02). pem.Decode alone skips any text
// before a block and may skip a malformed block to reach a later one; both
// are refused here. The block is decoded from the raw bytes, not the
// trimmed ones: Kensa v0.12.0 reads both key files with pem.Decode on the
// raw bytes, which finds a block only at the start of the file or after a
// newline, so a space, tab or CR right before BEGIN is refused here as it
// would be in Kensa (signing) or kensa verify (the kept public key). It
// returns a short reason on refusal.
func onePEMBlock(data []byte, want string) (*pem.Block, string) {
	body := bytes.TrimLeft(data, pemSpace)
	if len(body) == 0 {
		return nil, "empty"
	}
	if !bytes.HasPrefix(body, []byte("-----BEGIN ")) {
		return nil, "text before the PEM block"
	}
	if n := bytes.Count(data, []byte("-----BEGIN ")); n != 1 {
		return nil, fmt.Sprintf("%d PEM blocks", n)
	}
	block, rest := pem.Decode(data)
	if block == nil {
		return nil, "not a PEM file"
	}
	if len(bytes.Trim(rest, pemSpace)) != 0 {
		return nil, "text after the PEM block"
	}
	if len(block.Headers) != 0 {
		return nil, "PEM headers"
	}
	if block.Type != want {
		return nil, fmt.Sprintf("PEM type %q", block.Type)
	}
	return block, ""
}

func loadEvidencePrivateKey(path string) ([]byte, ed25519.PublicKey, error) {
	refuse := func(code, detail string) ([]byte, ed25519.PublicKey, error) {
		return nil, nil, &EvidenceKeyError{Code: code, Path: path, Detail: detail}
	}
	data, info, err := readKeyFile(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return refuse(EvidenceKeyMissing, "")
	case errors.Is(err, errKeySymlink):
		return refuse(EvidenceKeyInsecureMode, detailSymlink)
	case info != nil && !info.Mode().IsRegular():
		return refuse(EvidenceKeyInvalid, "not a regular file")
	case info != nil && info.Mode().Perm()&0o077 != 0:
		return refuse(EvidenceKeyInsecureMode, fmt.Sprintf("mode %04o", info.Mode().Perm()))
	case err != nil && info == nil:
		return refuse(EvidenceKeyUnreadable, err.Error())
	case err != nil:
		return refuse(EvidenceKeyInvalid, err.Error())
	}
	block, why := onePEMBlock(data, "PRIVATE KEY")
	if block == nil {
		return refuse(EvidenceKeyInvalid, why)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return refuse(EvidenceKeyInvalid, "PKCS#8: "+err.Error())
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return refuse(EvidenceKeyInvalid, fmt.Sprintf("%T", parsed))
	}
	return data, priv.Public().(ed25519.PublicKey), nil
}

// checkKeptPublicKey checks that path is a regular file holding exactly one
// PEM block, want's PKIX public key, and nothing else but whitespace. A
// missing file returns an error matching fs.ErrNotExist.
func checkKeptPublicKey(path string, want ed25519.PublicKey) error {
	data, _, err := readKeyFile(path)
	switch {
	case errors.Is(err, errKeySymlink):
		return errors.New("a symlink; kensa verify accepts regular files only")
	case err != nil:
		return err
	}
	block, why := onePEMBlock(data, "PUBLIC KEY")
	if block == nil {
		// Public-only: an archive an operator hands to an auditor must hold
		// the public key and nothing else.
		return errors.New("not exactly one PEM PUBLIC KEY block: " + why)
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("PKIX: %w", err)
	}
	got, ok := parsed.(ed25519.PublicKey)
	if !ok || !got.Equal(want) {
		return errors.New("holds a different key")
	}
	return nil
}

// ComposeWithEvidenceKey checks the evidence signing key and calls compose,
// which must compose the Kensa service (pkg/kensa reads KENSA_SIGNING_KEY and
// loads that file itself). Kensa is pointed at a private copy of the exact
// bytes that were checked, written to a new 0700 directory and removed as
// soon as compose returns, so the signer the service holds is the key that
// was checked and reported, whatever happens to the configured file
// meanwhile (system-kensa-evidence-key C-03). KENSA_SIGNING_KEY is restored
// to its earlier value, or unset again, before returning.
func ComposeWithEvidenceKey(configured, publicDir string, compose func() error) (EvidenceKey, error) {
	signingEnvMu.Lock()
	defer signingEnvMu.Unlock()
	key, raw, err := resolveEvidenceKey(os.Getenv, configured, publicDir)
	if err != nil {
		return EvidenceKey{}, err
	}
	defer clear(raw)
	dir, err := os.MkdirTemp("", "openwatch-kensa-key-")
	if err != nil {
		return EvidenceKey{}, fmt.Errorf("kensa: stage evidence signing key: %w", err)
	}
	defer os.RemoveAll(dir)
	staged := filepath.Join(dir, "signing.key")
	if err := os.WriteFile(staged, raw, 0o600); err != nil {
		return EvidenceKey{}, fmt.Errorf("kensa: stage evidence signing key: %w", err)
	}
	restore := setEnvFor(KensaSigningKeyEnv, staged)
	defer restore()
	if err := compose(); err != nil {
		return EvidenceKey{}, err
	}
	return key, nil
}

// signingEnvMu serializes every Kensa engine composition in the process.
// KENSA_SIGNING_KEY is process-wide and Kensa reads it while composing, so a
// composition that sets it must not overlap another composition.
var signingEnvMu sync.Mutex

// ComposeWithoutSigningKey runs compose with KENSA_SIGNING_KEY empty, then
// puts the operator's setting back. A read-only composition, such as the
// plan preview, uses it so that an operator's unusable key cannot fail it
// and is never loaded into it (system-kensa-evidence-key C-04). Kensa still
// creates a signer inside the composition, but planning signs nothing.
func ComposeWithoutSigningKey(compose func() error) error {
	signingEnvMu.Lock()
	defer signingEnvMu.Unlock()
	restore := setEnvFor(KensaSigningKeyEnv, "")
	defer restore()
	return compose()
}

// setEnvFor sets name to value and returns a function that puts back the
// earlier value, or unsets name if it was unset.
func setEnvFor(name, value string) func() {
	old, had := os.LookupEnv(name)
	_ = os.Setenv(name, value)
	return func() {
		if had {
			_ = os.Setenv(name, old)
		} else {
			_ = os.Unsetenv(name)
		}
	}
}
