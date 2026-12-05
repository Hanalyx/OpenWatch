#!/usr/bin/env bash
# Provision OpenWatch identity keys at install time. Invoked from the RPM
# %post and the DEB postinst.
#
# WHY this exists: in production the server deliberately refuses to
# auto-generate its signing material and exits if it is missing
# (cmd/openwatch/main.go: "There is no silent fallback to ephemeral — a
# binary with no signing key would 500 every login"). Auto-generation is
# a dev/test-only path. So the package — the production install boundary —
# must lay the keys down, exactly as it lays down the config and the unit.
#
# GENERATE-IF-ABSENT, never overwrite: regenerating jwt_private.pem would
# invalidate every issued token; regenerating credential.key would make
# every stored SSH credential and MFA secret permanently undecryptable. So
# both are created only when missing — this script is safe to re-run and
# safe across package upgrades.
#
# Idempotent and operator-rerunnable: `bash /usr/lib/openwatch/provision-identity-keys.sh`.
#
# Kensa evidence signing key (OW-106, spec system-kensa-evidence-key): Kensa
# signs each remediation evidence envelope with it. Without it Kensa would sign with
# a key pair it generates and discards, and nobody could verify those
# records. The key goes where the service will look for it: this script asks
# `openwatch evidence-key paths`, with /etc/openwatch/secrets.env loaded the
# way the unit loads it. The public half of every key used is kept as
# <key id>.pub in the public key directory, which an operator copies to an
# auditor's `kensa verify --trust-dir`. Nothing here overwrites or deletes a
# key or a public key file. If KENSA_SIGNING_KEY is set (an operator key from
# before OpenWatch provisioned one), that key keeps signing: no key is
# generated and only its public key is added.
#
# Rotate: `bash /usr/lib/openwatch/provision-identity-keys.sh --rotate-kensa-evidence-key`,
# then restart openwatch and any `openwatch worker`. Rotation switches keys
# only after the outgoing and the new key's public files are both in place
# and exactly the public key of their private key; otherwise the active key
# stays and the command exits 1 saying which file failed.

set -euo pipefail

ROTATE_KENSA=0
case "${1:-}" in
    "") ;;
    --rotate-kensa-evidence-key) ROTATE_KENSA=1 ;;
    *) echo "usage: provision-identity-keys.sh [--rotate-kensa-evidence-key]" >&2; exit 2 ;;
esac

KEYS_DIR="${OPENWATCH_KEYS_DIR:-/etc/openwatch/keys}"
JWT_KEY="$KEYS_DIR/jwt_private.pem"
DEK="$KEYS_DIR/credential.key"
OWNER_GROUP="${OPENWATCH_GROUP:-openwatch}"
SECRETS_ENV="${OPENWATCH_SECRETS_ENV:-/etc/openwatch/secrets.env}"
OPENWATCH_BIN="${OPENWATCH_BIN:-/usr/bin/openwatch}"
# The service's working directory: WorkingDirectory= in openwatch.service.
# A relative key path or public key directory resolves against it at
# runtime, so it is resolved against it here too, wherever the installer
# was started.
SERVICE_DIR="${OPENWATCH_SERVICE_DIR:-/var/lib/openwatch}"

if ! command -v openssl >/dev/null 2>&1; then
    echo "provision-identity-keys: openssl not found (it is a package dependency)" >&2
    exit 1
fi

fail() { echo "provision-identity-keys: $*" >&2; exit 1; }

# Kensa evidence key paths, resolved first: a path this script cannot use is
# refused before anything on disk changes. These are the effective paths, as
# the service resolves them. secrets.env is read as data by the binary
# (`--env-file`, systemd EnvironmentFile rules), never sourced: this script
# runs as root and must not evaluate it, and a value such as a path with a
# literal `$` must resolve as the service sees it. The binary refuses a path
# holding a control character (evidence_key_unsupported_path), as serve and
# the worker do, so each value below is one line. The binary runs in the
# service's working directory and prints absolute paths.
case "$OPENWATCH_BIN" in /*) ;; *) OPENWATCH_BIN="$PWD/$OPENWATCH_BIN" ;; esac
case "$SECRETS_ENV" in /*) ;; *) SECRETS_ENV="$PWD/$SECRETS_ENV" ;; esac
[ -x "$OPENWATCH_BIN" ] || fail "$OPENWATCH_BIN not found; cannot resolve the Kensa evidence key paths"
[ -d "$SERVICE_DIR" ] || fail "the service working directory $SERVICE_DIR does not exist; cannot resolve the Kensa evidence key paths as the service does"
env_args=()
[ -f "$SECRETS_ENV" ] && env_args=(--env-file "$SECRETS_ENV")
if ! paths="$(cd "$SERVICE_DIR" && "$OPENWATCH_BIN" "${env_args[@]}" evidence-key paths)"; then
    printf '%s\n' "$paths" >&2
    fail "openwatch evidence-key paths refused the configuration; nothing was changed"
fi
KENSA_KEY="$(printf '%s\n' "$paths" | sed -n 's/^key_file=//p')"
KENSA_SOURCE="$(printf '%s\n' "$paths" | sed -n 's/^key_source=//p')"
KENSA_PUB_DIR="$(printf '%s\n' "$paths" | sed -n 's/^public_key_dir=//p')"
[ -n "$KENSA_PUB_DIR" ] || fail "no Kensa evidence public key directory is configured"

# Key directory: 0750 so the service (running as the openwatch user, in the
# openwatch group) can traverse it, but it is not world-readable.
install -d -m 0750 -o root -g "$OWNER_GROUP" "$KEYS_DIR"

# JWT signing key — RSA 2048 PKCS#1 PEM (the loader accepts PKCS#1 or PKCS#8
# and requires >= 2048 bits). Mode 0640 root:openwatch: the service reads it
# via the group; root owns it.
if [ ! -f "$JWT_KEY" ]; then
    ( umask 077; openssl genrsa -out "$JWT_KEY" 2048 )
    chown "root:$OWNER_GROUP" "$JWT_KEY"
    chmod 0640 "$JWT_KEY"
    echo "provision-identity-keys: generated $JWT_KEY"
fi

# Credential DEK — exactly 32 raw bytes (AES-256). The loader REJECTS any
# group/other permission bits, so this must be 0600, owned by the service
# user so it can read its own key.
if [ ! -f "$DEK" ]; then
    ( umask 077; openssl rand -out "$DEK" 32 )
    chown "$OWNER_GROUP:$OWNER_GROUP" "$DEK"
    chmod 0600 "$DEK"
    echo "provision-identity-keys: generated $DEK"
fi

# --- Kensa evidence signing key (OW-106) -----------------------------------

# kensa_key_id prints the key ID Kensa writes in signing_key_id: the lowercase
# hex SHA-256 of the raw 32-byte Ed25519 public key (the last 32 bytes of its
# DER SubjectPublicKeyInfo).
kensa_key_id() {
    openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1
}

# is_ed25519_key succeeds when $1 is a readable Ed25519 private key.
is_ed25519_key() {
    local text
    text="$(openssl pkey -in "$1" -noout -text 2>/dev/null)" || return 1
    case "$text" in
        "ED25519 Private-Key"*) return 0 ;;
    esac
    return 1
}

# public_file_ok succeeds when $2 is a regular file whose bytes are exactly
# the public key PEM openssl derives from private key $1: no extra newline,
# no other block. Compared by digest, since command substitution would drop
# trailing newlines.
public_file_ok() {
    [ -f "$2" ] && [ ! -L "$2" ] || return 1
    local want got
    want="$(openssl pkey -in "$1" -pubout | sha256sum)" || return 1
    got="$(sha256sum < "$2")" || return 1
    [ "$want" = "$got" ]
}

# keep_public_key writes <key id>.pub for private key $1 when it is absent.
# It never replaces an existing file, and reports one that is not correct.
keep_public_key() {
    local key="$1" id pub tmp
    is_ed25519_key "$key" || { echo "provision-identity-keys: $key is not a readable Ed25519 private key; its public key was not kept" >&2; return 1; }
    id="$(kensa_key_id "$key")"
    pub="$KENSA_PUB_DIR/$id.pub"
    if [ ! -e "$pub" ] && [ ! -L "$pub" ]; then
        tmp="$(mktemp "$KENSA_PUB_DIR/.$id.XXXXXX")" || return 1
        if ! openssl pkey -in "$key" -pubout -out "$tmp" || ! chown "root:$OWNER_GROUP" "$tmp" ||
            ! chmod 0644 "$tmp" || ! mv -n "$tmp" "$pub"; then
            rm -f "$tmp"
            echo "provision-identity-keys: could not write $pub" >&2
            return 1
        fi
        echo "provision-identity-keys: kept Kensa evidence public key $pub"
    fi
    public_file_ok "$key" "$pub" || { echo "provision-identity-keys: $pub is not exactly the public key of $key; it was left unchanged" >&2; return 1; }
}


# Public key directory: readable by the service group. Created when missing;
# an existing one is left as the operator set it up.
[ -d "$KENSA_PUB_DIR" ] || install -d -m 0750 -o root -g "$OWNER_GROUP" "$KENSA_PUB_DIR"

if [ "$KENSA_SOURCE" = "KENSA_SIGNING_KEY" ]; then
    [ "$ROTATE_KENSA" -eq 0 ] || fail "KENSA_SIGNING_KEY is set; rotate that key yourself, or remove the setting to use the configured key file"
    if [ -f "$KENSA_KEY" ]; then
        keep_public_key "$KENSA_KEY" || :
    else
        echo "provision-identity-keys: KENSA_SIGNING_KEY names $KENSA_KEY, which does not exist; remediation will stay unavailable until it does" >&2
    fi
    exit 0
fi
[ -n "$KENSA_KEY" ] || fail "no Kensa evidence signing key file is configured"

if [ ! -e "$KENSA_KEY" ] && [ ! -L "$KENSA_KEY" ]; then
    # A parent directory that exists keeps its owner and mode: it may be the
    # service's own directory or one the operator set up. Only a directory
    # created here gets 0750 root:openwatch.
    key_parent="$(dirname "$KENSA_KEY")"
    [ -d "$key_parent" ] || install -d -m 0750 -o root -g "$OWNER_GROUP" "$key_parent"
    # Kensa refuses a key with any group or other bit: 0600, owned by the
    # service user so it can read its own key.
    ( umask 077; openssl genpkey -algorithm ed25519 -out "$KENSA_KEY" )
    chown "$OWNER_GROUP:$OWNER_GROUP" "$KENSA_KEY"
    chmod 0600 "$KENSA_KEY"
    echo "provision-identity-keys: generated $KENSA_KEY"
fi

if [ "$ROTATE_KENSA" -eq 0 ]; then
    keep_public_key "$KENSA_KEY" || :
    exit 0
fi

# Rotation: K1 is the active key, K2 the new one. Both public files must be
# correct before K2 replaces K1.
keep_public_key "$KENSA_KEY" || fail "rotation refused: the outgoing key's public file is missing or wrong; $KENSA_KEY is still active"
new="$KENSA_KEY.new"
rm -f "$new"
( umask 077; openssl genpkey -algorithm ed25519 -out "$new" ) || fail "rotation refused: could not generate a new key; $KENSA_KEY is still active"
new_pub="$KENSA_PUB_DIR/$(kensa_key_id "$new").pub"
if ! chown "$OWNER_GROUP:$OWNER_GROUP" "$new" || ! chmod 0600 "$new" || ! keep_public_key "$new"; then
    rm -f "$new"
    fail "rotation refused: the new key's public file $new_pub could not be written and checked; $KENSA_KEY is still active"
fi
mv -f "$new" "$KENSA_KEY"
echo "provision-identity-keys: rotated $KENSA_KEY to key $(kensa_key_id "$KENSA_KEY"); restart openwatch and any openwatch worker"
