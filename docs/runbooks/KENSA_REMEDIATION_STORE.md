# Kensa remediation store

**Last updated:** 2026-12-10 · **Applies to:** OpenWatch v0.8.6 (Eyrie)

OpenWatch remediates hosts through Kensa, which it links into the
`openwatch` binary. Kensa keeps its own SQLite store on the OpenWatch server:
the rollback pre-state it captured before each change, the signed record of
each transaction, and a journal of transactions still in progress. This
runbook covers the three tasks that touch that store directly:

- [Clear a held host](#clear-a-held-host): finish a transaction that Kensa
  says is still open on a host, so OpenWatch can remediate that host again.
- [Check the store before an upgrade](#check-the-store-before-an-upgrade):
  what the upgrade does with the store, and what to do when it stops.
- [Downgrade cost](#downgrade-cost): what you lose by going back to an
  earlier release once the store is migrated.

For the upgrade itself, see the [upgrade procedure](UPGRADE_PROCEDURE.md).

## The store at a glance

| Item | Value |
|---|---|
| Store | `/var/lib/openwatch/kensa/remediation.db`, set by `OPENWATCH_KENSA_STORE_PATH` in `openwatch.service` |
| Files | the database and, while it is open or after an unclean stop, `remediation.db-wal` and `remediation.db-shm` beside it |
| Recovery lock | `remediation.db.recover.lock` beside the database |
| Owner | the `openwatch` user and group, mode `0600` |
| Host name in the store | the host's IP address, exactly as OpenWatch stores it (for example `10.0.0.7`) |
| Kensa version | the version the package provides as `openwatch-kensa-engine` (below) |

Find the Kensa version this release links:

```bash
# RHEL family
rpm -q --provides openwatch | grep openwatch-kensa-engine
# Debian / Ubuntu
dpkg-query -W -f='${Provides}\n' openwatch
```

OpenWatch does not ship the `kensa` command. To clear a held host you need
the `kensa` command of exactly that version. A different version reads the
store differently, and a newer one migrates the store when it opens it, which
an earlier release cannot undo (see [Downgrade cost](#downgrade-cost)).

## Clear a held host

### What you see

From Kensa v0.14.0, Kensa admits new work on a host only while no other
transaction there is unfinished. A transaction is unfinished when it was
interrupted (for example, the server lost power or the service was killed
mid-apply), when its own rollback left a step to restore, or when Kensa lost
the connection and does not know whether the host finished the work.

OpenWatch then fails every remediation and rollback on that host. The
request ends `failed` and its reason includes
`the host has an unfinished transaction`. The failure notification says only
that remediation did not complete; open the request to read the reason. The
reason names the transaction and the command that finishes it, one of:

| Kensa names | When |
|---|---|
| `kensa recover --host HOST` | the transaction was interrupted, or a recovery did not finish |
| `kensa recover --host HOST --txn UUID --acknowledge-quiescence` | Kensa does not know whether the work on the host stopped |
| `kensa rollback --host HOST --txn UUID` | a run's own rollback left a step to restore |

Other hosts are not affected. OpenWatch does not clear a held host by
itself: you finish the transaction with the `kensa` command, as below.

### Before you run anything

1. **Check the host for armed timers.** For changes that can cut off SSH,
   Kensa arms a deadman timer on the host before it applies the change. If
   the change is interrupted, the timer fires about two minutes later and
   restores the captured pre-state on its own. In Kensa v0.12.0 these
   mechanisms arm a timer: `service_enabled`, `service_disabled`,
   `service_masked`, `pam_module_configure`, `pam_module_arg`,
   `authselect_feature_enable`, `package_absent`, `apt_absent`,
   `command_exec`, `crypto_policy_set` and `crypto_policy_subpolicy`.
   Every other mechanism has no timer: the host stays as the interrupted
   transaction left it until you recover it. On the host, look for a timer
   that has not fired yet:

   ```bash
   systemctl list-timers --all 'kensa-rollback-*'
   atq
   ls -l /var/lib/kensa/deadman/
   ```

   Releases up to Kensa v0.13.0 record no timers in the store, so recovery
   cannot cancel them. A timer still armed (for example, on a host that was
   down when it was due) can fire after you recover and revert later work.
   Let it fire, or remove it, before you recover.

2. **Check the host for later changes.** Recovery writes back the state
   captured before the interrupted change, over any later change to the same
   setting. If someone changed that setting since, decide which value the
   host should keep before you recover.

3. **Know what recovery cannot restore.** A rule marked
   `transactional: false` captures no pre-state, so recovery has nothing to
   write back for it. Restore that change by hand.

### Run the command

Run the `kensa` command **on the OpenWatch server, as the `openwatch`
user**, against the service's store. Running it as root leaves root-owned
files in `/var/lib/openwatch/kensa/` that the service cannot open.

Kensa reaches the host over SSH with **your own credentials**, not the ones
OpenWatch stores: use an account that can become root on the host. The
`openwatch` user must be able to read the key, so stage a copy for the
duration and remove it afterwards:

```bash
sudo install -d -m 0700 -o openwatch -g openwatch /var/lib/openwatch/recover-key
sudo install -m 0600 -o openwatch -g openwatch ~/.ssh/id_ed25519 /var/lib/openwatch/recover-key/id
```

Then run the command the failure reason named, with `--db` added before the
subcommand and `--host` set to the IP address exactly as the reason gives it.
A host name, or another address of the same machine, does not match:

```bash
sudo -u openwatch kensa --db /var/lib/openwatch/kensa/remediation.db \
    recover --host 10.0.0.7 \
    --user admin --key /var/lib/openwatch/recover-key/id --sudo
```

Add `--sudo-password` if the account's sudo needs one, and `--port` if SSH
is not on port 22. Kensa accepts a host key it has not seen before unless you
pass `--strict-host-keys`; pass it once the host's key is in
`/var/lib/openwatch/.ssh/known_hosts` and you have checked it.

Read the output. `recover` exits non-zero when it refused or failed a
transaction, and prints why on stderr. Follow what it says, then run it
again. When it succeeds, remove the key and retry the remediation in
OpenWatch:

```bash
sudo rm -rf /var/lib/openwatch/recover-key
```

### While recovery runs

`kensa recover` takes the store's recovery lock for the whole store, not one
host:

- While it runs, every OpenWatch remediation and rollback that uses the
  store, on any host, fails with
  `kensa: store is being recovered by another process`. Nothing on the host
  changes. Retry the request once recovery has finished.
- If an OpenWatch remediation is running when you start it, `recover`
  refuses at once with `store: recover lock held by another process` and
  changes nothing. Wait for the remediation to finish, then run it again.

To avoid both, run recovery in a quiet period, or stop the service first
with `sudo systemctl stop openwatch`. A stop waits up to 30 minutes for a
running remediation to finish (`TimeoutStopSec` in `openwatch.service`), so
it does not cut one short and leave another host held.

## Check the store before an upgrade

Kensa v0.14.0 migrates the store to schema 4 the first time it opens it. That
migration refuses a store that holds a transaction an earlier release left
interrupted: it changes nothing, names each transaction, and every
remediation fails until the transaction is finished with the earlier
release's `kensa recover`. The upgrade checks for this before it changes
anything.

### What the upgrade does

On every package upgrade, after it stops the service and before it migrates
PostgreSQL, the package's upgrade helper
(`/usr/lib/openwatch/openwatch-upgrade.sh`):

1. Copies the store's database, `-wal` and `-shm` files into
   `/var/lib/openwatch/backups/kensa-pre-upgrade-<UTC time>/`. This is your
   restore point for the store. The backup cleanup does not prune these
   copies: remove old ones yourself.
2. Runs the new binary's `openwatch kensa-store-check`. It reads a scratch
   copy of the store, never the store itself, and asks whether the new
   binary's Kensa would refuse to migrate it.

If the copy or the check fails, or the check finds an interrupted
transaction, the helper prints `KENSA STORE CHECK FAILED`, leaves the service
**stopped**, leaves PostgreSQL and the store unchanged, and exits non-zero,
so `dnf` or `apt` reports the upgrade as needing attention. The check lists
each transaction and its host.

The check only matters when the store is older than schema 4 and the new
binary's Kensa migrates it to 4 or later. Otherwise it reports the store as
clear.

### When the check stops the upgrade

The new package is installed but the service is stopped. The earlier
release's `kensa` command finishes the transactions:

1. Install the `kensa` command of the version the **earlier** release
   linked. Not the new one: the new one would open the store and refuse it
   the same way.
2. For each host the check listed, do
   [Clear a held host](#clear-a-held-host), with that command.
   Some cases have no route: a transaction interrupted on a host that no
   longer exists or cannot be reached cannot be finished. Move the store
   aside (keep it for its history) so Kensa starts a new one, and accept that
   its rollback pre-state is no longer available from OpenWatch.
3. Run the check again with the new binary, as the `openwatch` user:

   ```bash
   sudo -u openwatch openwatch kensa-store-check \
       --db /var/lib/openwatch/kensa/remediation.db \
       --work-dir /var/lib/openwatch/backups
   ```

   Exit 0 means clear. Exit 3 means interrupted transactions remain, and it
   lists them. Exit 1 means the check itself failed.
4. Finish the upgrade by running the helper again. It backs up the store
   again, checks it, migrates PostgreSQL and starts the service. On
   Debian or Ubuntu, `sudo dpkg --configure -a` runs it and clears the
   half-configured package. On the RHEL family, run
   `sudo /usr/lib/openwatch/openwatch-upgrade.sh`.

### Checking ahead of the upgrade

If the installed release already has `openwatch kensa-store-check`, you can
ask the same question before you install the new package. Stop the service
first, so the store is consistent, and give the schema the new release's
Kensa migrates to:

```bash
sudo systemctl stop openwatch
sudo -u openwatch openwatch kensa-store-check \
    --db /var/lib/openwatch/kensa/remediation.db \
    --work-dir /var/lib/openwatch/backups --target-schema 4
sudo systemctl start openwatch
```

### When the database is down

The store check needs no database, so it runs before the helper checks
whether PostgreSQL is reachable, and a found transaction stops the upgrade
the same way. If the store is clear and the database is unreachable, the
helper skips the migration with a warning, does not fail the package, and
leaves the service stopped. Once the database is up, run `openwatch migrate`
as in the [upgrade procedure](UPGRADE_PROCEDURE.md), then
`sudo systemctl start openwatch`.

### If remediation is unavailable after an upgrade

If the service starts on a store its Kensa refuses (for example, a store
copied in after the upgrade), scans keep working and remediation is
unavailable. Shortly after it starts, the service checks a copy of the
store in the background; when that check fails twice, 5 seconds apart,
`/api/v1/health` reports `degraded` and the log names the refused
transactions. Stop the service and follow
[When the check stops the upgrade](#when-the-check-stops-the-upgrade) from
step 1.

The same applies to a store that does not open at all, for example one that
is damaged or not readable by the `openwatch` user. Each remediation request
then fails with "Remediation did not start: the Kensa remediation store could
not be opened on this server; see docs/runbooks/KENSA_REMEDIATION_STORE.md.
No host change was made." The reason is in the log, never in the request:
the startup check's `kensa store check failed twice` line carries code
`kensa_store_unavailable` and the reason in its `detail` field, and each
refused request's log carries Kensa's own text:

```bash
sudo journalctl -u openwatch -b | grep kensa_store_unavailable
```

The check copies the store into its own directory. If that directory has
less free space than twice the store plus 64 MiB, the check is skipped with
a `kensa store check skipped` warning and health stays `healthy`; free some
space and restart the service to run it. A `kensa-store-check-*` directory there is a copy;
one older than an hour is removed at the next start.

## Downgrade cost

Store migration 4 is one way. Kensa has no command that takes a store back
to schema 3, and an earlier Kensa refuses a schema 4 store when it opens it.
After an upgrade to a release that links Kensa v0.14.0 or later, an earlier
OpenWatch release starts with remediation unavailable until its store is
replaced.

To go back, follow the [rollback in the upgrade procedure](UPGRADE_PROCEDURE.md#rollback)
for the binary and PostgreSQL, and with the service stopped, restore the
store from the `kensa-pre-upgrade-<UTC time>` copy the upgrade took:

```bash
sudo systemctl stop openwatch
K=/var/lib/openwatch/kensa
sudo -u openwatch mkdir /var/lib/openwatch/kensa-migrated
for f in remediation.db remediation.db-wal remediation.db-shm; do
    if sudo test -e "$K/$f"; then sudo -u openwatch mv "$K/$f" /var/lib/openwatch/kensa-migrated/; fi
done
sudo install -m 0600 -o openwatch -g openwatch \
    /var/lib/openwatch/backups/kensa-pre-upgrade-<UTC time>/remediation.db* "$K/"
```

That restore has a cost. The copy holds nothing recorded since the upgrade:

- Every remediation made since the upgrade loses its rollback pre-state.
  OpenWatch still lists those remediations, but a rollback of one fails,
  because Kensa no longer has the transaction. Reverse those changes by hand
  if you need to.
- A transaction interrupted since the upgrade is not in the copy, so its
  host is not held. Restore that host by hand before you remediate it again.

Keep the migrated store you moved aside. It is the only record of those
transactions.
