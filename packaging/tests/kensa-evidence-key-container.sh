#!/usr/bin/env bash
# Runs inside a throwaway rockylinux:9 or ubuntu:24.04 container as root, for
# kensa_evidence_key_provision_test.go (spec system-kensa-evidence-key AC-15,
# AC-16). Expects:
#   /src/provision-identity-keys.sh   the helper under test (read-only)
#   /usr/bin/openwatch                the built binary (read-only)
#   /srv/ro/keys/ev.key               a key prepared on the host (rw mount)
#   /srv/ro/pub/<id>.pub              its public key (read-only mount)
# /var/lib/openwatch is made as the packages ship it (0750 openwatch:openwatch):
# it is the unit's WorkingDirectory, where relative key paths resolve.
# Prints one "RESULT <case> <field>=<value>" line per observation.
set -u
S=/src/provision-identity-keys.sh
r() { echo "RESULT $1 $2=$3"; }
key_id() { openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1; }
pub_ok() { [ -f "$2" ] && [ ! -L "$2" ] && [ "$(openssl pkey -in "$1" -pubout | sha256sum)" = "$(sha256sum < "$2")" ] && echo 1 || echo 0; }
st() { stat -c '%a %U:%G' "$1" 2>/dev/null | tr ' ' '_' || echo absent; }
h() { sha256sum < "$1" 2>/dev/null | cut -c1-16 || echo absent; }
exists() { [ -e "$1" ] && echo 1 || echo 0; }
reset() {
    rm -rf /etc/openwatch /srv/ow /srv/op /srv/svc /srv/opdir /srv/fresh /var/lib/openwatch /tmp/elsewhere
    mkdir -p /etc/openwatch /srv/op /var/lib/openwatch /tmp/elsewhere
    chown openwatch:openwatch /var/lib/openwatch; chmod 0750 /var/lib/openwatch
}
run() { bash $S "$@" >/tmp/out 2>/tmp/err; echo $?; }
# run_elsewhere runs the helper the way an installer started in another
# directory would.
run_elsewhere() { (cd /tmp/elsewhere && bash $S "$@" >/tmp/out 2>/tmp/err; echo $?); }
# service_check runs evidence-key check where the service runs.
service_check() {
    local args=()
    [ -f /etc/openwatch/secrets.env ] && args=(--env-file /etc/openwatch/secrets.env)
    (cd /var/lib/openwatch && openwatch "${args[@]}" evidence-key check >/tmp/check 2>&1; echo $?)
}

getent group openwatch >/dev/null || groupadd -r openwatch
id openwatch >/dev/null 2>&1 || useradd -r -g openwatch openwatch
K=/etc/openwatch/keys/kensa-evidence.key
P=/etc/openwatch/keys/kensa-evidence-public

# ---- AC-15 provisioning ------------------------------------------------------
reset
r fresh_default_paths exit "$(run)"
id1=$(key_id $K)
r fresh_default_paths key_mode_owner "$(st $K)"
r fresh_default_paths public_dir_mode_owner "$(st $P)"
r fresh_default_paths public_file_mode_owner "$(st $P/$id1.pub)"
r fresh_default_paths public_file_ok "$(pub_ok $K $P/$id1.pub)"
r fresh_default_paths public_files "$(ls $P | tr '\n' ',')"

before_key=$(h $K); before_pub=$(h $P/$id1.pub)
r rerun exit "$(run)"
r rerun key_unchanged "$([ "$(h $K)" = "$before_key" ] && echo 1 || echo 0)"
r rerun public_file_unchanged "$([ "$(h $P/$id1.pub)" = "$before_pub" ] && echo 1 || echo 0)"
r rerun public_files "$(ls $P | tr '\n' ',')"

reset
mkdir -p /srv/ow
cat > /etc/openwatch/openwatch.toml <<'EOF'
[kensa]
evidence_signing_key_file = "/srv/ow/ev.key"
evidence_public_key_dir   = "/srv/ow/pub"
EOF
r effective_paths_from_config exit "$(run)"
r effective_paths_from_config key_mode_owner "$(st /srv/ow/ev.key)"
r effective_paths_from_config public_file_ok "$(pub_ok /srv/ow/ev.key /srv/ow/pub/$(key_id /srv/ow/ev.key).pub)"
r effective_paths_from_config default_key_created "$(exists $K)"

reset
( umask 077; openssl genpkey -algorithm ed25519 -out /srv/op/my.key ); chown openwatch:openwatch /srv/op/my.key
op_hash=$(h /srv/op/my.key); op_id=$(key_id /srv/op/my.key)
printf 'OPENWATCH_DATABASE_DSN=postgres://x\nKENSA_SIGNING_KEY="/srv/op/my.key"\n' > /etc/openwatch/secrets.env
r operator_key exit "$(run)"
r operator_key generated_key "$(exists $K)"
r operator_key operator_key_unchanged "$([ "$(h /srv/op/my.key)" = "$op_hash" ] && echo 1 || echo 0)"
r operator_key public_file_ok "$(pub_ok /srv/op/my.key $P/$op_id.pub)"

reset
printf 'KENSA_SIGNING_KEY=/srv/op/gone.key\n' > /etc/openwatch/secrets.env
r operator_key_missing exit "$(run)"
r operator_key_missing generated_key "$(exists $K)"
r operator_key_missing stderr_names_path "$(grep -c /srv/op/gone.key /tmp/err)"

# An existing parent of the configured key keeps its owner and mode; only a
# parent the helper creates gets 0750 root:openwatch.
reset
mkdir -p /srv/svc /srv/opdir
chown openwatch:openwatch /srv/svc; chmod 0770 /srv/svc
chmod 2711 /srv/opdir
printf '[kensa]\nevidence_signing_key_file = "/srv/svc/ev.key"\nevidence_public_key_dir = "/srv/svc/pub"\n' > /etc/openwatch/openwatch.toml
r existing_service_parent exit "$(run)"
r existing_service_parent parent_mode_owner "$(st /srv/svc)"
r existing_service_parent key_mode_owner "$(st /srv/svc/ev.key)"
r existing_service_parent public_file_ok "$(pub_ok /srv/svc/ev.key /srv/svc/pub/$(key_id /srv/svc/ev.key).pub)"
sed -i 's#/srv/svc/ev.key#/srv/opdir/ev.key#' /etc/openwatch/openwatch.toml
r existing_operator_parent exit "$(run)"
r existing_operator_parent parent_mode_owner "$(st /srv/opdir)"
r existing_operator_parent key_mode_owner "$(st /srv/opdir/ev.key)"
sed -i 's#/srv/opdir/ev.key#/srv/fresh/keys/ev.key#' /etc/openwatch/openwatch.toml
r new_parent exit "$(run)"
r new_parent parent_mode_owner "$(st /srv/fresh/keys)"
r new_parent key_mode_owner "$(st /srv/fresh/keys/ev.key)"

# Relative paths resolve in the service's working directory, wherever the
# installer starts.
reset
printf '[kensa]\nevidence_signing_key_file = "kensa/ev.key"\nevidence_public_key_dir = "kensa/pub"\n' > /etc/openwatch/openwatch.toml
r relative_config_elsewhere exit "$(run_elsewhere)"
r relative_config_elsewhere key_mode_owner "$(st /var/lib/openwatch/kensa/ev.key)"
r relative_config_elsewhere public_file_ok "$(pub_ok /var/lib/openwatch/kensa/ev.key /var/lib/openwatch/kensa/pub/$(key_id /var/lib/openwatch/kensa/ev.key).pub)"
r relative_config_elsewhere created_elsewhere "$( (ls -d /tmp/elsewhere/kensa /kensa 2>/dev/null || true) | wc -l)"
r relative_config_elsewhere service_check_exit "$(service_check)"

reset
mkdir -p /var/lib/openwatch/op
( umask 077; openssl genpkey -algorithm ed25519 -out /var/lib/openwatch/op/rel.key ); chown openwatch:openwatch /var/lib/openwatch/op/rel.key
rel_id=$(key_id /var/lib/openwatch/op/rel.key)
printf 'KENSA_SIGNING_KEY=op/rel.key\n' > /etc/openwatch/secrets.env
r relative_operator_key_elsewhere exit "$(run_elsewhere)"
r relative_operator_key_elsewhere generated_key "$(exists $K)"
r relative_operator_key_elsewhere public_file_ok "$(pub_ok /var/lib/openwatch/op/rel.key $P/$rel_id.pub)"
r relative_operator_key_elsewhere service_check_exit "$(service_check)"

# Through a symlinked directory and "..", the helper uses the key the kernel
# opens. /srv/a/link points at /srv/real/sub, so /srv/a/link/../k.key is
# /srv/real/k.key (configured); a cleaned path would name the other valid
# key, /srv/a/k.key. symlink_case <case> <secrets.env line>
symlink_case() {
    reset
    rm -rf /srv/real /srv/a
    mkdir -p /srv/real/sub /srv/a
    ln -s /srv/real/sub /srv/a/link
    ln -s /srv/real/sub /var/lib/openwatch/link
    for k in /srv/real/k.key /srv/a/k.key /var/lib/openwatch/k.key; do
        ( umask 077; openssl genpkey -algorithm ed25519 -out "$k" ); chown openwatch:openwatch "$k"
    done
    local want
    want=$(key_id /srv/real/k.key)
    printf '%s\n' "$2" > /etc/openwatch/secrets.env
    r "$1" exit "$(run_elsewhere)"
    r "$1" archived_only_configured "$([ "$(ls $P)" = "$want.pub" ] && echo 1 || echo 0)"
    r "$1" service_check_exit "$(service_check)"
    r "$1" service_key_is_configured "$([ "$(sed -n 's/^key_id=//p' /tmp/check)" = "$want" ] && echo 1 || echo 0)"
}
symlink_case symlinked_dir_absolute 'KENSA_SIGNING_KEY=/srv/a/link/../k.key'
# Relative to /var/lib/openwatch: link/../k.key is /srv/real/k.key, a
# cleaned path /var/lib/openwatch/k.key.
symlink_case symlinked_dir_relative 'KENSA_SIGNING_KEY=link/../k.key'

# A configured key generated through the symlinked directory lands where the
# kernel puts it, with its public key in the directory the service reads.
reset
rm -rf /srv/real /srv/a
mkdir -p /srv/real/sub /srv/a
ln -s /srv/real/sub /srv/a/link
printf '[kensa]\nevidence_signing_key_file = "/srv/a/link/../gen.key"\nevidence_public_key_dir = "/srv/a/link/../pub"\n' > /etc/openwatch/openwatch.toml
r symlinked_dir_generated exit "$(run_elsewhere)"
r symlinked_dir_generated generated_at_kernel_path "$(exists /srv/real/gen.key)"
r symlinked_dir_generated generated_at_cleaned_path "$(exists /srv/a/gen.key)"
r symlinked_dir_generated public_file_ok "$(pub_ok /srv/real/gen.key /srv/real/pub/$(key_id /srv/real/gen.key).pub)"
r symlinked_dir_generated service_check_exit "$(service_check)"
rm -rf /srv/real /srv/a

# The helper's own settings file and binary named relative to where it was
# started still resolve there, though it asks the binary from the service's
# directory.
reset
( umask 077; openssl genpkey -algorithm ed25519 -out /srv/op/s.key ); chown openwatch:openwatch /srv/op/s.key
printf 'KENSA_SIGNING_KEY=/srv/op/s.key\n' > /tmp/elsewhere/s.env
r relative_helper_settings exit "$( (cd /tmp/elsewhere && OPENWATCH_SECRETS_ENV=s.env OPENWATCH_BIN=../../usr/bin/openwatch bash $S >/tmp/out 2>/tmp/err; echo $?) )"
r relative_helper_settings generated_key "$(exists $K)"
r relative_helper_settings public_file_ok "$(pub_ok /srv/op/s.key $P/$(key_id /srv/op/s.key).pub)"

reset
rmdir /var/lib/openwatch
r service_dir_missing exit "$(run)"
r service_dir_missing jwt_created "$(exists /etc/openwatch/keys/jwt_private.pem)"
r service_dir_missing stderr_names_dir "$(grep -c 'service working directory /var/lib/openwatch does not exist' /tmp/err)"

# ---- AC-16 rotation ----------------------------------------------------------
rotation_case() { # $1 case, $2 damage command (may be empty)
    reset; run >/dev/null
    local k1 k1hash k1pub
    k1=$(key_id $K); k1hash=$(h $K)
    [ -n "$2" ] && eval "$2"
    k1pub=$(h $P/$k1.pub)
    r "$1" exit "$(run --rotate-kensa-evidence-key)"
    r "$1" active_is_k1 "$([ "$(h $K)" = "$k1hash" ] && echo 1 || echo 0)"
    r "$1" k1_public_file_unchanged "$([ "$(h $P/$k1.pub)" = "$k1pub" ] && echo 1 || echo 0)"
    r "$1" stderr_names_k1_public_file "$(grep -c "$k1.pub" /tmp/err)"
    r "$1" new_key_file_left "$(exists $K.new)"
    r "$1" refused_for_outgoing "$(grep -c "outgoing key's public file" /tmp/err)"
    r "$1" public_file_count "$(ls $P | wc -l)"
    r "$1" active_mode_owner "$(st $K)"
    if [ "$(h $K)" != "$k1hash" ]; then
        r "$1" k2_public_file_ok "$(pub_ok $K $P/$(key_id $K).pub)"
    fi
}
rotation_case success ""
rotation_case k1_archive_damaged ': > "$P/$k1.pub"'
rotation_case k1_archive_other_key 'openssl genpkey -algorithm ed25519 | openssl pkey -pubout > "$P/$k1.pub"'
rotation_case k1_archive_private_appended 'cat $K >> "$P/$k1.pub"'
rotation_case k1_archive_extra_newline 'echo >> "$P/$k1.pub"'

reset
cat > /etc/openwatch/openwatch.toml <<'EOF'
[kensa]
evidence_signing_key_file = "/srv/ro/keys/ev.key"
evidence_public_key_dir   = "/srv/ro/pub"
EOF
rohash=$(h /srv/ro/keys/ev.key); ropubs=$(ls /srv/ro/pub | tr '\n' ',')
r k2_archive_unwritable exit "$(run --rotate-kensa-evidence-key)"
r k2_archive_unwritable active_is_k1 "$([ "$(h /srv/ro/keys/ev.key)" = "$rohash" ] && echo 1 || echo 0)"
r k2_archive_unwritable new_key_file_left "$(exists /srv/ro/keys/ev.key.new)"
r k2_archive_unwritable refused_for_new "$(grep -c "the new key's public file" /tmp/err)"
r k2_archive_unwritable public_files_unchanged "$([ "$(ls /srv/ro/pub | tr '\n' ',')" = "$ropubs" ] && echo 1 || echo 0)"

reset
( umask 077; openssl genpkey -algorithm ed25519 -out /srv/op/my.key ); chown openwatch:openwatch /srv/op/my.key
op_hash=$(h /srv/op/my.key)
printf 'KENSA_SIGNING_KEY=/srv/op/my.key\n' > /etc/openwatch/secrets.env
r operator_key_set exit "$(run --rotate-kensa-evidence-key)"
r operator_key_set operator_key_unchanged "$([ "$(h /srv/op/my.key)" = "$op_hash" ] && echo 1 || echo 0)"
r operator_key_set generated_key "$(exists $K)"
echo DONE
