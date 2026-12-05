#!/usr/bin/env bash
# In-container steps for kensa_evidence_key_upgrade_test.go (spec
# system-kensa-evidence-key AC-18, AC-19). The container runs with host
# networking, so the test reaches serve here and serve reaches the SSH
# fixture on the host. Each call is one step:
#
#   setup <rpm|deb> <pg port>   prerequisites, a local PostgreSQL, a systemctl shim
#   install <file>              install a package (rpm -i / dpkg -i)
#   upgrade <file> [dir]        upgrade to a package (rpm -U / dpkg -i), started in dir
#   secrets <dsn> [key path]    write /etc/openwatch/secrets.env
#   operator-key [dir]          make <dir>/my.key (0600 openwatch) and my.pub; dir
#                               defaults to /srv/op
#   migrate                     openwatch migrate; prints the schema version
#   version                     prints the schema version
#   admin <user> <pass>         openwatch create-admin
#   serve-start <port>          start serve as the openwatch user
#   serve-stop                  stop it
#   file-facts <path>           "<mode> <owner:group> <sha256>" or "absent"
#   ls <dir>                    file names, one per line
#   cat <path>                  file contents
set -euo pipefail
step="$1"; shift
pgport_file=/tmp/pgport

psql_ow() { PGPASSWORD=ow psql -h 127.0.0.1 -p "$(cat $pgport_file)" -U ow -d owdb -tAc "$1"; }

case "$step" in
setup)
    kind="$1" port="$2"
    echo "$port" > $pgport_file
    if [ "$kind" = rpm ]; then
        prereqs="postgresql-server postgresql openssl findutils procps-ng util-linux"
        # The test's prepared image already has them; a bare image installs.
        # shellcheck disable=SC2086
        rpm -q $prereqs >/dev/null 2>&1 || dnf install -y -q $prereqs >/tmp/prereq.log 2>&1
        initdb_cmd="initdb"; pgctl="pg_ctl"; data=/var/lib/pgsql/data
    else
        export DEBIAN_FRONTEND=noninteractive
        prereqs="postgresql openssl procps passwd"
        # shellcheck disable=SC2086
        if ! dpkg -s $prereqs >/dev/null 2>&1; then
            apt-get -qq update >/tmp/prereq.log 2>&1
            apt-get -qq install -y $prereqs >>/tmp/prereq.log 2>&1
        fi
        bin=$(ls -d /usr/lib/postgresql/*/bin | sort -V | tail -1)
        initdb_cmd="$bin/initdb"; pgctl="$bin/pg_ctl"; data=/var/lib/postgresql/ow-data
    fi
    mkdir -p /run/postgresql "$data" && chown postgres:postgres /run/postgresql "$data"
    su postgres -c "$initdb_cmd -D $data" >/dev/null
    su postgres -c "$pgctl -D $data -o '-c listen_addresses=127.0.0.1 -p $port' -l /tmp/pg.log -w start" >/dev/null
    su postgres -c "psql -h 127.0.0.1 -p $port -q -c \"CREATE USER ow PASSWORD 'ow' SUPERUSER;\""
    su postgres -c "createdb -h 127.0.0.1 -p $port -O ow owdb"
    printf '#!/bin/sh\necho "$@" >> /tmp/systemctl.log\nexit 0\n' > /usr/bin/systemctl
    chmod +x /usr/bin/systemctl
    ;;
install)
    case "$1" in
    *.rpm) rpm -i --nodeps "$1" ;;
    *.deb) dpkg -i --force-depends "$1" >/tmp/dpkg.log 2>&1 || { cat /tmp/dpkg.log; exit 1; } ;;
    esac
    ;;
upgrade)
    if [ -n "${2:-}" ]; then mkdir -p "$2" && cd "$2"; fi
    case "$1" in
    *.rpm) rpm -U --nodeps "$1" ;;
    *.deb) dpkg -i --force-depends "$1" >/tmp/dpkg.log 2>&1 || { cat /tmp/dpkg.log; exit 1; } ;;
    esac
    ;;
secrets)
    {
        echo "OPENWATCH_DATABASE_DSN=$1"
        if [ -n "${2:-}" ]; then echo "KENSA_SIGNING_KEY=$2"; fi
    } > /etc/openwatch/secrets.env
    chown root:openwatch /etc/openwatch/secrets.env
    chmod 0640 /etc/openwatch/secrets.env
    ;;
operator-key)
    d="${1:-/srv/op}"
    mkdir -p "$d"
    ( umask 077; openssl genpkey -algorithm ed25519 -out "$d/my.key" )
    chown openwatch:openwatch "$d/my.key"
    openssl pkey -in "$d/my.key" -pubout -out "$d/my.pub"
    openssl pkey -in "$d/my.key" -pubout -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1
    ;;
migrate)
    set -a; . /etc/openwatch/secrets.env; set +a
    openwatch migrate >/tmp/migrate.log 2>&1 || { cat /tmp/migrate.log; exit 1; }
    psql_ow 'SELECT max(version_id) FROM goose_db_version'
    ;;
version)
    psql_ow 'SELECT max(version_id) FROM goose_db_version'
    ;;
admin)
    set -a; . /etc/openwatch/secrets.env; set +a
    openwatch create-admin --username "$1" --email "$1@example.com" --password "$2" >/dev/null
    ;;
serve-start)
    mkdir -p /var/lib/openwatch/kensa && chown openwatch:openwatch /var/lib/openwatch/kensa
    : > /tmp/serve.log; chmod 0666 /tmp/serve.log
    runuser -u openwatch -- bash -c "set -a; . /etc/openwatch/secrets.env; set +a;
        export OPENWATCH_SERVER_LISTEN=127.0.0.1:$1 OPENWATCH_KENSA_RULES_DIR=/rules \
               OPENWATCH_KENSA_STORE_PATH=/var/lib/openwatch/kensa/remediation.db;
        cd /var/lib/openwatch && nohup openwatch serve --config /etc/openwatch/openwatch.toml >>/tmp/serve.log 2>&1 &"
    ;;
serve-stop)
    pkill -TERM -f 'openwatch serve' || true
    for _ in $(seq 1 100); do pgrep -f 'openwatch serve' >/dev/null || exit 0; sleep 0.1; done
    pkill -KILL -f 'openwatch serve' || true
    ;;
file-facts)
    if [ -e "$1" ]; then
        echo "$(stat -c '%a %U:%G' "$1") $(sha256sum < "$1" | cut -d' ' -f1)"
    else
        echo absent
    fi
    ;;
ls)
    ls -1 "$1" 2>/dev/null || true
    ;;
cat)
    cat "$1"
    ;;
*)
    echo "unknown step $step" >&2
    exit 2
    ;;
esac
