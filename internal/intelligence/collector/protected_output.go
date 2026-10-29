package collector

import (
	"encoding/hex"
	"math"
	"net/netip"
	"strconv"
	"strings"
)

// validProtectedOutput distinguishes a complete empty category from an output
// the tolerant legacy parsers would silently discard or coerce to zero.
func validProtectedOutput(key string, raw []byte) bool {
	text := strings.TrimSpace(string(raw))
	if strings.HasPrefix(key, "config:") {
		fields := strings.Fields(text)
		if len(fields) != 2 || fields[1] != strings.TrimPrefix(key, "config:") || len(fields[0]) != 64 {
			return false
		}
		_, err := hex.DecodeString(fields[0])
		return err == nil
	}
	if key == "uptime" {
		fields := strings.Fields(text)
		if len(fields) != 2 {
			return false
		}
		for _, field := range fields {
			n, err := strconv.ParseFloat(field, 64)
			if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n < 0 || n >= float64(math.MaxInt64) {
				return false
			}
		}
		return true
	}
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		switch key {
		case "users.passwd", "users.shadow", "groups":
			parts := strings.Split(line, ":")
			count := 7
			if key == "users.shadow" {
				count = 9
			}
			if key == "groups" {
				count = 4
			}
			if len(parts) != count || parts[0] == "" {
				return false
			}
			if key == "users.shadow" {
				for i := 2; i <= 7; i++ {
					if parts[i] != "" {
						n, err := strconv.ParseInt(parts[i], 10, 32)
						if err != nil || n < -1 {
							return false
						}
					}
				}
			} else {
				if _, err := strconv.ParseUint(parts[2], 10, 32); err != nil {
					return false
				}
				if key == "users.passwd" {
					if _, err := strconv.ParseUint(parts[3], 10, 32); err != nil {
						return false
					}
				}
			}
		case "packages":
			if strings.HasPrefix(line, "Desired=") || strings.HasPrefix(line, "| ") || strings.HasPrefix(line, "|/ ") || strings.HasPrefix(line, "||/ ") || strings.HasPrefix(line, "+++") {
				continue
			}
			if len(fields) == 2 {
				continue
			}
			if len(fields) < 4 || !isDpkgStatus(fields[0]) {
				return false
			}
		case "services":
			if len(fields) < 4 || !strings.HasSuffix(fields[0], ".service") {
				return false
			}
		case "ports":
			if fields[0] == "State" {
				continue
			}
			if len(fields) < 5 || fields[0] != "LISTEN" {
				return false
			}
			host, port, ok := splitHostPort(fields[3])
			if !ok {
				return false
			}
			if host != "*" {
				if _, err := netip.ParseAddr(host); err != nil {
					return false
				}
			}
			if _, err := strconv.ParseUint(port, 10, 16); err != nil {
				return false
			}
		case "mountpoints":
			if len(fields) != 6 || !strings.HasPrefix(fields[1], "/") {
				return false
			}
			for _, index := range []int{4, 5} {
				if _, err := strconv.ParseUint(fields[index], 10, 32); err != nil {
					return false
				}
			}
		}
	}
	return true
}

// completeShadowCoverage refuses to infer password status for a passwd account
// whose shadow entry was absent. This cannot synthesize an unlock or renew age.
func completeShadowCoverage(passwd, shadow []byte) bool {
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(shadow)), "\n") {
		if line == "" {
			continue
		}
		name, _, _ := strings.Cut(line, ":")
		if seen[name] {
			return false
		}
		seen[name] = true
	}
	for _, line := range strings.Split(strings.TrimSpace(string(passwd)), "\n") {
		if line == "" {
			continue
		}
		name, _, _ := strings.Cut(line, ":")
		if !seen[name] {
			return false
		}
	}
	return true
}
