package discovery

import (
	"strconv"
	"strings"
)

// deriveOSFamily picks the value persisted into hosts.os_family — the
// distro ID (rhel, ubuntu, rocky, centos, almalinux, debian, opensuse,
// sles, …) the front-end's osDisplayLabel mapping consumes. The full
// distro ID lets the UI render "Ubuntu" vs "Debian" vs "Rocky" instead
// of collapsing every Debian-derivative under one label (spec
// frontend-host-list-os AC-01..AC-03).
//
// Precedence:
//
//  1. /etc/os-release's ID field, lower-cased — the canonical distro
//     identifier. Always preferred when present.
//  2. The first recognized rollup family from ID_LIKE — only when ID
//     is empty. Lets old/minimal distros still classify into "debian"
//     or "rhel" so policy filtering keeps working.
//  3. "other" — when neither ID nor ID_LIKE produced a recognized
//     family.
//
// Spec system-host-discovery v1.3.0 AC-22.
func deriveOSFamily(osID, osIDLike string) string {
	id := strings.ToLower(strings.TrimSpace(osID))
	if id != "" {
		return id
	}
	like := strings.ToLower(osIDLike)
	parts := strings.Fields(strings.ReplaceAll(like, ",", " "))
	for _, p := range parts {
		switch p {
		case "rhel", "fedora", "centos", "rocky", "almalinux", "ol", "amzn", "amazon":
			return "rhel"
		case "ubuntu", "debian", "raspbian":
			return "debian"
		case "opensuse", "opensuse-leap", "opensuse-tumbleweed", "sles", "suse":
			return "suse"
		case "alpine":
			return "alpine"
		case "arch", "manjaro":
			return "arch"
		case "gentoo":
			return "gentoo"
		}
	}
	return "other"
}

// parseDfRoot extracts (total, used, free) in GB from `df -BG /` output.
// Expected layout (BSD coreutils df):
//
//	Filesystem  1G-blocks  Used  Available  Use%  Mounted on
//	/dev/sda1   50G        12G   38G        25%   /
//
// Returns (0,0,0) if parse fails — partial-success semantics (C-03).
func parseDfRoot(out []byte) (total, used, free int) {
	lines := strings.Split(string(out), "\n")
	if len(lines) < 2 {
		return 0, 0, 0
	}

	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		if fields[len(fields)-1] != "/" {
			continue
		}
		total = parseGB(fields[1])
		used = parseGB(fields[2])
		free = parseGB(fields[3])
		return
	}
	return 0, 0, 0
}

func parseGB(s string) int {
	s = strings.TrimSuffix(s, "G")
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0
	}
	return n
}

func firstWord(s string) string {
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) > 0 {

			if strings.EqualFold(fields[0], "Status:") && len(fields) > 1 {
				return strings.ToLower(fields[1])
			}
			return strings.ToLower(fields[0])
		}
	}
	return ""
}

// nilIfEmpty + nilIfZero turn zero-values into SQL NULLs at bind time so
// missing fields persist as NULL, not "" or 0.
func nilIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

func nilIfZero(n int) any {
	if n == 0 {
		return nil
	}
	return n
}
