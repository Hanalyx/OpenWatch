// Package envfile reads a systemd EnvironmentFile as data.
//
// The packaged unit loads /etc/openwatch/secrets.env with EnvironmentFile=.
// Package scripts that run as root need the same settings, and sourcing the
// file with a shell would evaluate it: `$(...)`, backquotes and `$VAR` would
// run or expand where systemd keeps them literal. Parse follows systemd's
// own reader (src/basic/env-file.c, parse_env_file_internal) so an install
// script and the service resolve every setting to the same value, including
// a path with a literal `$`.
//
// Spec: system-kensa-evidence-key C-07.
package envfile

import (
	"fmt"
	"os"
	"strings"
	"unicode/utf8"
)

// Assignment is one KEY=VALUE pair, in file order.
type Assignment struct {
	Key, Value string
}

const (
	newline    = "\n\r"
	whitespace = " \t\n\r"
	comments   = "#;"
	// shellNeedEscape is what a backslash escapes inside double quotes.
	shellNeedEscape = "\"\\`$"
)

type state int

const (
	preKey state = iota
	key
	preValue
	value
	valueEscape
	singleQuoteValue
	doubleQuoteValue
	doubleQuoteValueEscape
	comment
	commentEscape
)

// Parse returns the assignments in data as systemd's EnvironmentFile= reads
// them. Lines that systemd ignores (no "=", an invalid name, an invalid
// UTF-8 value) are skipped. Nothing is expanded or executed.
func Parse(data []byte) []Assignment {
	var out []Assignment
	var k, v strings.Builder
	lastKeyWS, lastValueWS := -1, -1
	st := preKey
	push := func() {
		name := k.String()
		if lastKeyWS >= 0 {
			name = name[:lastKeyWS]
		}
		val := v.String()
		if lastValueWS >= 0 && lastValueWS <= len(val) {
			val = val[:lastValueWS]
		}
		if validName(name) && utf8.ValidString(val) && !strings.ContainsRune(val, 0) {
			out = append(out, Assignment{Key: name, Value: val})
		}
		k.Reset()
		v.Reset()
		lastKeyWS, lastValueWS = -1, -1
	}
	in := func(set string, c byte) bool { return strings.IndexByte(set, c) >= 0 }

	for i := 0; i < len(data); i++ {
		c := data[i]
		switch st {
		case preKey:
			if in(comments, c) {
				st = comment
			} else if !in(whitespace, c) {
				st = key
				lastKeyWS = -1
				k.WriteByte(c)
			}
		case key:
			if in(newline, c) {
				st = preKey
				k.Reset()
			} else if c == '=' {
				st = preValue
				lastValueWS = -1
			} else {
				if !in(whitespace, c) {
					lastKeyWS = -1
				} else if lastKeyWS < 0 {
					lastKeyWS = k.Len()
				}
				k.WriteByte(c)
			}
		case preValue:
			switch {
			case in(newline, c):
				st = preKey
				push()
			case c == '\'':
				st = singleQuoteValue
			case c == '"':
				st = doubleQuoteValue
			case c == '\\':
				st = valueEscape
			case !in(whitespace, c):
				st = value
				v.WriteByte(c)
			}
		case value:
			switch {
			case in(newline, c):
				st = preKey
				push()
			case c == '\\':
				st = valueEscape
				lastValueWS = -1
			default:
				if !in(whitespace, c) {
					lastValueWS = -1
				} else if lastValueWS < 0 {
					lastValueWS = v.Len()
				}
				v.WriteByte(c)
			}
		case valueEscape:
			st = value
			if !in(newline, c) {
				v.WriteByte(c)
			}
		case singleQuoteValue:
			if c == '\'' {
				st = preValue
			} else {
				v.WriteByte(c)
			}
		case doubleQuoteValue:
			if c == '"' {
				st = preValue
			} else if c == '\\' {
				st = doubleQuoteValueEscape
			} else {
				v.WriteByte(c)
			}
		case doubleQuoteValueEscape:
			st = doubleQuoteValue
			if in(shellNeedEscape, c) {
				v.WriteByte(c)
			} else if c != '\n' {
				v.WriteByte('\\')
				v.WriteByte(c)
			}
		case comment:
			if c == '\\' {
				st = commentEscape
			} else if in(newline, c) {
				st = preKey
			}
		case commentEscape:
			st = comment
		}
	}
	switch st {
	case preValue, value, valueEscape, singleQuoteValue, doubleQuoteValue, doubleQuoteValueEscape:
		push()
	}
	return out
}

// validName is systemd's env_name_is_valid: a letter or underscore, then
// letters, digits and underscores.
func validName(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '_', c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z':
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}

// Load parses the file at path and sets each assignment in the process
// environment, later assignments winning, as systemd does for a unit.
func Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("envfile: %w", err)
	}
	for _, a := range Parse(data) {
		if err := os.Setenv(a.Key, a.Value); err != nil {
			return fmt.Errorf("envfile: set %s: %w", a.Key, err)
		}
	}
	return nil
}
