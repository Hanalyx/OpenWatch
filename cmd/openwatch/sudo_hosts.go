package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/Hanalyx/openwatch/internal/config"
	"github.com/Hanalyx/openwatch/internal/db/migrations"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// sudoRefusalReasons are the scan failure reasons that mean sudo on the host
// needs a password and OpenWatch sent none.
var sudoRefusalReasons = []string{"sudo_password_required", "sudo_refused"}

// sudoHostsInTx runs inside the listing's transaction after its queries.
// Tests use it to prove the transaction is read only; it is nil otherwise.
var sudoHostsInTx func(context.Context, pgx.Tx) error

type sudoHost struct {
	name, address, reason string
	at                    time.Time
}

type sudoHostsReport struct {
	recorded []sudoHost // host_connection_profile.sudo_mode = 'password'
	failed   []sudoHost // latest finished scan failed with a sudo refusal reason
	migrated bool       // the schema is at this binary's latest migration
}

// cmdSudoPasswordHosts lists the hosts that may need passwordless sudo or root
// SSH login before this release can reach root on them. It only reads, inside
// one read-only transaction bounded by --timeout. It prints host names,
// addresses and times, never a credential, DSN or user name. Exit 0 whether or
// not hosts are listed; 1 only when it cannot run.
func cmdSudoPasswordHosts(cfg *config.Config, args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("sudo-password-hosts", flag.ContinueOnError)
	fs.SetOutput(stderr)
	timeout := fs.Duration("timeout", 10*time.Second, "give up after this long, including the connection and each query")
	notice := fs.Bool("notice", false, "upgrade notice: print a warning only when hosts used a sudo password, otherwise nothing")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "openwatch sudo-password-hosts: --timeout must be positive")
		return 1
	}
	if cfg.Database.DSN == "" {
		fmt.Fprintln(stderr, "openwatch sudo-password-hosts: no database is configured")
		return 1
	}
	r, err := listSudoPasswordHosts(context.Background(), cfg.Database.DSN, *timeout)
	if err != nil {
		fmt.Fprintf(stderr, "openwatch sudo-password-hosts: %s\n", sudoHostsFailure(err, *timeout))
		return 1
	}
	if *notice {
		writeSudoHostsNotice(stdout, r)
	} else {
		writeSudoHostsReport(stdout, r)
	}
	return 0
}

func listSudoPasswordHosts(parent context.Context, dsn string, timeout time.Duration) (sudoHostsReport, error) {
	var r sudoHostsReport
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	cc, err := pgx.ParseConfig(dsn)
	if err != nil {
		return r, errSudoHostsConfig
	}
	cc.ConnectTimeout = timeout
	// The server stops a slow or blocked statement itself, so a lock held by
	// another session cannot keep this command, or the upgrade, waiting.
	cc.RuntimeParams["statement_timeout"] = strconv.FormatInt(timeout.Milliseconds(), 10)
	cc.RuntimeParams["application_name"] = "openwatch sudo-password-hosts"
	conn, err := pgx.ConnectConfig(ctx, cc)
	if err != nil {
		return r, errors.Join(errSudoHostsConnect, err)
	}
	defer func() { _ = conn.Close(context.Background()) }()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return r, err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()

	r.recorded, err = sudoHostRows(ctx, tx, `SELECT h.hostname, COALESCE(host(h.ip_address), ''), '', p.updated_at
  FROM host_connection_profile p
  JOIN hosts h ON h.id = p.host_id AND h.deleted_at IS NULL
 WHERE p.sudo_mode = $1
 ORDER BY h.hostname, h.id`, "password")
	if err != nil {
		return r, err
	}
	latest, err := latestMigration()
	if err != nil {
		return r, err
	}
	var applied int64
	if err = tx.QueryRow(ctx, `SELECT CASE WHEN to_regclass('goose_db_version') IS NULL THEN 0
  ELSE (SELECT COALESCE(max(version_id), 0) FROM goose_db_version WHERE is_applied) END`).Scan(&applied); err != nil {
		return r, err
	}
	r.migrated = applied >= latest
	if r.migrated {
		r.failed, err = sudoHostRows(ctx, tx, `SELECT h.hostname, COALESCE(host(h.ip_address), ''), l.failure_reason, l.finished_at
  FROM (SELECT DISTINCT ON (host_id) host_id, status, failure_reason, finished_at
          FROM scan_runs
         WHERE finished_at IS NOT NULL
         ORDER BY host_id, finished_at DESC, id DESC) l
  JOIN hosts h ON h.id = l.host_id AND h.deleted_at IS NULL
 WHERE l.status = 'failed' AND l.failure_reason = ANY($1)
 ORDER BY h.hostname, h.id`, sudoRefusalReasons)
		if err != nil {
			return r, err
		}
	}
	if sudoHostsInTx != nil {
		if err = sudoHostsInTx(ctx, tx); err != nil {
			return r, err
		}
	}
	return r, nil
}

func sudoHostRows(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]sudoHost, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []sudoHost
	for rows.Next() {
		var h sudoHost
		if err := rows.Scan(&h.name, &h.address, &h.reason, &h.at); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// latestMigration is the highest migration version this binary embeds.
func latestMigration() (int64, error) {
	names, err := migrations.List()
	if err != nil {
		return 0, err
	}
	var latest int64
	for _, name := range names {
		prefix, _, ok := strings.Cut(name, "_")
		if v, err := strconv.ParseInt(prefix, 10, 64); ok && err == nil && v > latest {
			latest = v
		}
	}
	if latest == 0 {
		return 0, errors.New("no embedded migrations")
	}
	return latest, nil
}

var (
	errSudoHostsConfig  = errors.New("sudo-password-hosts: unusable database settings")
	errSudoHostsConnect = errors.New("sudo-password-hosts: connect")
)

// sudoHostsFailure names the failure without the driver's text, which can
// carry the database user or host.
func sudoHostsFailure(err error, timeout time.Duration) string {
	var pg *pgconn.PgError
	switch {
	case errors.Is(err, context.DeadlineExceeded) || errors.As(err, &pg) && pg.Code == "57014":
		return fmt.Sprintf("timed out after %s; nothing was listed", timeout)
	case errors.Is(err, errSudoHostsConfig):
		return "the database settings could not be read"
	case errors.Is(err, errSudoHostsConnect):
		return "cannot reach the database"
	case errors.As(err, &pg):
		return "the database refused the query (SQLSTATE " + pg.Code + ")"
	}
	return "the query failed"
}

const sudoHostsCaveat = "The list can include a host already given passwordless sudo: once a host is recorded this way, OpenWatch tries the password first, which also works there. Confirm each host by running, as OpenWatch's account on the host: sudo -n true"

func writeSudoHostsReport(w io.Writer, r sudoHostsReport) {
	fmt.Fprintln(w, "Hosts that may be affected (OpenWatch last reached root on them with a sudo password):")
	writeSudoHostLines(w, r.recorded, false)
	fmt.Fprintln(w, sudoHostsCaveat)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Hosts whose latest scan failed because sudo refused OpenWatch's account without a password:")
	if !r.migrated {
		fmt.Fprintln(w, "  Not available yet: the database is not migrated to this release, the first to record this reason. Run this command again after the upgrade.")
		return
	}
	writeSudoHostLines(w, r.failed, true)
}

func writeSudoHostsNotice(w io.Writer, r sudoHostsReport) {
	if len(r.recorded) == 0 {
		return
	}
	fmt.Fprintf(w, "WARNING: %d host(s) used a sudo password, which this release does not send.\n", len(r.recorded))
	fmt.Fprintln(w, "Scans, remediation and privileged reads on them fail until each has passwordless sudo for OpenWatch's account, or root login with an SSH key:")
	writeSudoHostLines(w, r.recorded, false)
	fmt.Fprintln(w, sudoHostsCaveat)
	fmt.Fprintln(w, "See the runbook docs/runbooks/PRIVILEGED_ACCESS.md. After the upgrade, run: openwatch sudo-password-hosts")
}

func writeSudoHostLines(w io.Writer, hosts []sudoHost, failed bool) {
	if len(hosts) == 0 {
		fmt.Fprintln(w, "  none")
		return
	}
	for _, h := range hosts {
		if failed {
			fmt.Fprintf(w, "  %s  %s  %s  %s\n", printable(h.name), printable(h.address), h.reason, h.at.UTC().Format(time.RFC3339))
		} else {
			fmt.Fprintf(w, "  %s  %s  recorded %s\n", printable(h.name), printable(h.address), h.at.UTC().Format(time.RFC3339))
		}
	}
}

// printable keeps a stored host name from writing terminal control sequences.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
}
