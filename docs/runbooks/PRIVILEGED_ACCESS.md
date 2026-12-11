# Privileged access without a sudo password

**Last updated:** 2026-12-10 · **Applies to:** OpenWatch v0.8.6 (Eyrie)

OpenWatch reads most compliance evidence, and makes every remediation change,
as root on the managed host. This release reaches root in one of two ways:

- the host's SSH credential logs in as `root`, or
- the credential's user runs `sudo` without being asked for a password.

**Sudo that asks for a password is not supported in this release.** OpenWatch
does not send the credential's password to `sudo`. It refuses to rather than
risk a lockout: one password sent to `sudo` can count as more than one failed
attempt under the host's PAM policy (for example `pam_faillock`), and this
release has no way to confirm a host's PAM policy first.

This runbook covers finding the affected hosts and changing them to one of
the two supported setups.

## What an affected host shows

On a host whose `sudo` asks for a password, OpenWatch reports one of two
reasons:

- `sudo_password_required`: sudo said a password is required, and OpenWatch
  sent none.
- `sudo_refused`: sudo refused OpenWatch's account without a password, in a
  message OpenWatch does not recognize, for example in another language. The
  fix is the same.

Where the reasons appear:

- Scans fail with the reason. The host keeps its last completed results. No
  new pass or fail is recorded.
- Remediation, remediation preview and rollback fail with the reason. A
  change made before the upgrade cannot be rolled back from OpenWatch on this
  host until it is changed to one of the setups below.
- The privileged facts that discovery and the collector read (for example
  `/etc/shadow` and the firewall rules) show as not evaluated, with the
  reason.
- The privilege layer of the host's connection check shows as not
  evaluated, with the reason. The host still reads as online.

Nothing runs unprivileged in place of a privileged command, and no password
reaches `sudo`.

The privileged facts that the collector and discovery read cannot tell
sudo's refusal apart from the command's own failure unless sudo's message is
in English. On such a host those facts show `execution_not_established`
instead. Scans, remediation and the connection check's privilege layer
always show one of the two reasons above.

## Find the affected hosts

On the OpenWatch server, run it as the `openwatch` service user with the
database secret loaded, as for `openwatch migrate`:

```bash
sudo -u openwatch sh -c 'set -a; . /etc/openwatch/secrets.env; set +a; openwatch sudo-password-hosts'
```

The command only reads the database. It prints host names, addresses and
times, never a credential. It has two sections:

- **Hosts that may be affected.** OpenWatch last reached root on these hosts
  with a sudo password. The list can include a host that no longer needs one:
  once a host is recorded this way, OpenWatch tries the password first, and
  that also works on a host that was later given passwordless sudo. A host
  that is not listed did not use a password the last time OpenWatch reached
  root on it.
- **Hosts whose latest scan failed because sudo refused OpenWatch's account
  without a password.** Before the upgrade, this section says it is not
  available yet: only this release records the reason. Run the command again
  after the upgrade and the first scan cycle.

The package upgrade runs the same command and prints a warning that names
the hosts in the first section. If it cannot reach the database in time, it
prints one notice and the upgrade continues.

### Confirm on the host

Log in to the host as the credential's user and run:

```bash
sudo -n true && echo "passwordless sudo: OK"
```

`sudo -n` never prompts. If it prints the OK line, the host is supported. If
it prints an error (in English, `sudo: a password is required`), the host
needs one of the changes below. The check works in any language setting:
only the OK line matters.

## Option 1: passwordless sudo for OpenWatch's account

Use a dedicated account for OpenWatch on each host, not a person's account.

### What the account needs

OpenWatch runs every privileged command as

```
sudo -n -- /bin/sh -c '<OpenWatch wrapper>' ow-exec <one-time value> '<command>'
```

The command is whatever the compliance rule or remediation needs, and the
rule corpus runs arbitrary shell commands (for example `find`, `grubby`,
`dnf`, `systemctl`, `sed`). So the account needs to run `/bin/sh` as root with
any arguments.

**This cannot usefully be narrowed to specific commands.** Allowing
`/bin/sh` with any arguments is the same as allowing everything: anyone who
can use the account can run any command as root. Listing individual
commands instead would not work, because OpenWatch always runs `/bin/sh`.
Treat the account as root-equivalent, and protect its credential
accordingly. This was already true when OpenWatch sent the password to
`sudo`: the stored password gave the same access.

### Configure it

As root on the host, with `owadmin` standing for OpenWatch's account:

```bash
cat > /etc/sudoers.d/openwatch <<'EOF'
# OpenWatch runs compliance checks and remediation as root through /bin/sh.
# This is equivalent to unrestricted root for this account.
owadmin ALL=(root) NOPASSWD: ALL
EOF
chmod 0440 /etc/sudoers.d/openwatch
visudo -cf /etc/sudoers.d/openwatch
```

`visudo -c` must report the file as parsed OK. A syntax error in a sudoers
file can stop `sudo` working for every user, so do not skip it.

If your sudoers sets `requiretty` (older RHEL and CentOS releases did by
default), add `Defaults:owadmin !requiretty` to the same file: OpenWatch's
commands run without a terminal.

Then confirm, as `owadmin`:

```bash
sudo -n true && echo "passwordless sudo: OK"
```

## Option 2: log in as root with an SSH key

Give OpenWatch a credential whose user name is `root`, with key
authentication. OpenWatch then uses no `sudo` at all.

On the host, as root:

```bash
install -d -m 0700 /root/.ssh
cat openwatch.pub >> /root/.ssh/authorized_keys
chmod 0600 /root/.ssh/authorized_keys
```

In `/etc/ssh/sshd_config`, allow root to log in with a key only, then reload
`sshd`:

```
PermitRootLogin prohibit-password
```

Keep a second session open while you reload `sshd`, so a mistake does not
lock you out.

## Then, in OpenWatch

1. If you changed the credential (option 2), update the host's credential
   or the system default credential in OpenWatch.
2. Use the host's **Reconnect** action, then run a scan. The scan completes,
   and the privilege layer of the connection check reads OK again.

## Why not keep using the password

Supporting password sudo safely needs OpenWatch to know, for each host, that
one password sent to `sudo` counts as at most one failed attempt. That
depends on the host's sudo and PAM configuration, which this release cannot
validate. Without that, a scan cycle across many hosts with a stale or
rotated password could lock the account everywhere. A later release is
planned to add validated host profiles for password sudo.
