#!/usr/bin/env bash
# Apply pending OpenWatch DB migrations during a package UPGRADE, with an
# auto-backup restore point and a fail-safe service state. Invoked by the
# RPM %post / DEB postinst ONLY on upgrade (never on a fresh install — a
# fresh install has no database yet).
#
# Sequence (single-instance appliance model):
#   0. name the hosts that last used a sudo password (read only; a failure
#      prints one line and never blocks the upgrade)
#   1. stop the service  -> never run the old binary against a new schema
#   2. back up Kensa's remediation store (database, -wal, -shm) and ask the
#      new binary whether its Kensa would refuse to migrate it
#      (`openwatch kensa-store-check`); a refusal stops here, before
#      PostgreSQL is touched, with the store unchanged. Needs no database.
#   3. confirm the DB is reachable + already initialized (else warn, leave
#      the service stopped, and exit 0 without migrating)
#   4. `openwatch migrate --backup-dir`  -> pg_dump restore point, then apply
#      (each migration is transactional; a failure rolls back atomically)
#   5. success -> start the service
#      failure -> leave it STOPPED, print the restore path, exit non-zero so
#                 the package manager surfaces that the upgrade needs attention
#
# NOT `set -e`: we handle each failure explicitly to control the fail mode.
set -uo pipefail

# Config/secrets paths default to the production locations; the env
# overrides exist ONLY so the e2e test can point them at a scratch fixture.
CONF="${OPENWATCH_UPGRADE_CONF:-/etc/openwatch/upgrade.conf}"
AUTO_BACKUP=yes
BACKUP_DIR=/var/lib/openwatch/backups
# Must match OPENWATCH_KENSA_STORE_PATH in openwatch.service.
KENSA_STORE=/var/lib/openwatch/kensa/remediation.db
# shellcheck source=/dev/null
[ -f "$CONF" ] && . "$CONF"

# The migrate command reads the same config the service does. The DB secret
# the systemd unit injects from secrets.env is handed to the binary as data
# (`--env-file`, systemd EnvironmentFile rules): this scriptlet runs as root
# and never sources that file with a shell.
SECRETS="${OPENWATCH_SECRETS_ENV:-/etc/openwatch/secrets.env}"
ow_env=()
[ -f "$SECRETS" ] && ow_env=(--env-file "$SECRETS")

log() { echo "openwatch upgrade: $*"; }
err() { echo "openwatch upgrade: $*" >&2; }

if ! command -v openwatch >/dev/null 2>&1; then
    err "openwatch binary not found; skipping auto-migrate."
    exit 0
fi

# This release no longer sends a credential's password to sudo. Name the hosts
# that last reached root that way before anything changes. Read only, bounded
# by the command's 10 s statement timeout with `timeout` as a backstop; a
# failure prints one notice and never blocks the upgrade.
if notice=$(timeout 20 openwatch sudo-password-hosts --notice 2>/dev/null); then
    if [ -n "$notice" ]; then
        printf '%s\n' "$notice" >&2
    fi
else
    err "could not list the hosts that used a sudo password; after the upgrade, run:  openwatch sudo-password-hosts"
fi

log "stopping service for migration"
systemctl stop openwatch.service >/dev/null 2>&1 || :

# Kensa's remediation store holds rollback pre-state and the transaction
# journal. Copy it while the service is stopped, so the copy is consistent,
# then ask the NEW binary whether its Kensa would refuse to migrate it: a
# store holding a transaction an earlier release left interrupted is refused
# at start, which would leave remediation unavailable. Both happen before
# PostgreSQL is touched, so stopping here leaves everything as it was. They
# need no database, so they run before the reachability check below: an
# unreachable database must not skip this gate. Spec release-upgrade C-07.
if [ -f "$KENSA_STORE" ]; then
    kensa_backup="${BACKUP_DIR}/kensa-pre-upgrade-$(date -u +%Y%m%dT%H%M%SZ)"
    if ! mkdir -p "$kensa_backup" || ! cp -p "$KENSA_STORE" "$kensa_backup/"; then
        err "could not back up the Kensa remediation store to $kensa_backup."
        err "The openwatch service has been left STOPPED and nothing was migrated."
        exit 1
    fi
    for suffix in -wal -shm; do
        if [ -f "$KENSA_STORE$suffix" ] && ! cp -p "$KENSA_STORE$suffix" "$kensa_backup/"; then
            err "could not back up $KENSA_STORE$suffix to $kensa_backup."
            err "The openwatch service has been left STOPPED and nothing was migrated."
            exit 1
        fi
    done
    log "backed up the Kensa remediation store to $kensa_backup"
    if ! openwatch kensa-store-check --db "$KENSA_STORE" --work-dir "$BACKUP_DIR"; then
        err "KENSA STORE CHECK FAILED. The openwatch service has been left STOPPED,"
        err "the database was NOT migrated, and the Kensa store is unchanged."
        err "A copy of the store is in $kensa_backup/ ."
        err "Follow docs/runbooks/KENSA_REMEDIATION_STORE.md, then run:"
        err "    /usr/lib/openwatch/openwatch-upgrade.sh"
        exit 1
    fi
fi

# DB reachable + initialized? `migrate --status` exits 0 when it can connect.
# If not (DB down / not yet provisioned), do NOT fail the package: warn, and
# leave the service stopped rather than run the new binary against an
# unmigrated schema. The operator migrates and starts it once the DB is up.
if ! openwatch "${ow_env[@]}" migrate --status >/dev/null 2>&1; then
    err "database not reachable: migrations were NOT applied, and the openwatch"
    err "service has been left STOPPED so the new binary does not run against"
    err "an unmigrated schema."
    err "once the database is up, run:  openwatch migrate  &&  systemctl start openwatch"
    exit 0
fi

args=()
if [ "${AUTO_BACKUP:-yes}" = "yes" ]; then
    args+=(--backup-dir "$BACKUP_DIR")
fi

if openwatch "${ow_env[@]}" migrate "${args[@]}"; then
    log "migration succeeded; starting service"
    systemctl start openwatch.service >/dev/null 2>&1 || :
    exit 0
fi

# Fail-safe: migration failed (and rolled back — DDL is transactional). Leave
# the service stopped rather than run the new binary against an un-migrated
# schema, and tell the operator exactly how to recover.
err "MIGRATION FAILED. The openwatch service has been left STOPPED to avoid"
err "running against an un-migrated schema. Your data is intact (each"
err "migration runs in a transaction and rolled back)."
if [ "${AUTO_BACKUP:-yes}" = "yes" ]; then
    err "A pre-migration backup is in ${BACKUP_DIR}/ . To restore if needed:"
    err "    psql \"\$OPENWATCH_DATABASE_DSN\" < ${BACKUP_DIR}/openwatch-pre-upgrade-*.sql"
fi
err "After resolving the cause:  openwatch migrate  &&  systemctl start openwatch"
exit 1
