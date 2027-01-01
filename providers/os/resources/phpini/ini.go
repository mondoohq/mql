// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

// Package phpini reads PHP's configuration the way PHP does: php.ini and the
// files of its scan directory, and the pools of PHP-FPM, whose php_value and
// php_admin_value lines override them.
package phpini

import (
	"strconv"
	"strings"
)

// Entry is one directive line of an ini file.
type Entry struct {
	// Section is the name in the [section] header above the line, as
	// written. PHP ignores most sections; PHP-FPM names a pool with one.
	Section string
	Key     string
	// Value is the value as ini_get returns it.
	Value string
	// Conditional marks a line in a [PATH=] or [HOST=] section, which
	// applies only to some scripts.
	Conditional bool
}

// Parse reads the directive lines of an ini file. Lines that are not
// directives (comments, blank lines, sections) yield no entry.
func Parse(content string) []Entry {
	content = strings.TrimPrefix(content, "\ufeff")
	var entries []Entry
	section := ""
	conditional := false
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == ';' || line[0] == '#' {
			continue
		}
		if line[0] == '[' {
			end := strings.IndexByte(line, ']')
			if end < 0 {
				continue
			}
			section = strings.TrimSpace(line[1:end])
			upper := strings.ToUpper(section)
			conditional = strings.HasPrefix(upper, "PATH=") || strings.HasPrefix(upper, "HOST=")
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:eq])
		if key == "" {
			continue
		}
		entries = append(entries, Entry{
			Section:     section,
			Key:         key,
			Value:       parseValue(line[eq+1:]),
			Conditional: conditional,
		})
	}
	return entries
}

// parseValue reads the value of a directive. A quoted value is taken as
// written. An unquoted value ends at a ';' comment, and PHP turns the
// words on, yes and true into "1" and off, no, false, none and null into an
// empty string.
func parseValue(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	switch raw[0] {
	case '"':
		var b strings.Builder
		for i := 1; i < len(raw); i++ {
			c := raw[i]
			if c == '\\' && i+1 < len(raw) && (raw[i+1] == '"' || raw[i+1] == '\\') {
				b.WriteByte(raw[i+1])
				i++
				continue
			}
			if c == '"' {
				return b.String()
			}
			b.WriteByte(c)
		}
		return b.String()
	case '\'':
		if end := strings.IndexByte(raw[1:], '\''); end >= 0 {
			return raw[1 : end+1]
		}
		return raw[1:]
	}
	if i := strings.IndexByte(raw, ';'); i >= 0 {
		raw = strings.TrimSpace(raw[:i])
	}
	switch strings.ToLower(raw) {
	case "on", "yes", "true":
		return "1"
	case "off", "no", "false", "none", "null":
		return ""
	}
	return raw
}

// Bool reads a directive value as PHP reads a boolean setting: true, yes
// and on are true, and anything else is true only if it starts with a
// number other than zero.
func Bool(value string) bool {
	v := strings.ToLower(strings.TrimSpace(value))
	switch v {
	case "true", "yes", "on":
		return true
	}
	return atoi(v) != 0
}

// DisplayErrors reads display_errors, which also takes stderr and stdout as
// on.
func DisplayErrors(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "stderr", "stdout":
		return true
	}
	return Bool(value)
}

// atoi reads the leading digits of a value the way C's atoi does, so "1 "
// and "2foo" count while "foo" reads as zero.
func atoi(v string) int {
	end := 0
	if end < len(v) && (v[end] == '-' || v[end] == '+') {
		end++
	}
	for end < len(v) && v[end] >= '0' && v[end] <= '9' {
		end++
	}
	n, _ := strconv.Atoi(v[:end])
	return n
}

// List splits a comma-separated directive such as disable_functions.
func List(value, sep string) []string {
	var out []string
	for _, part := range strings.Split(value, sep) {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// Defaults are PHP's built-in values of the directives this package
// interprets, as `php -n` reports them. They are the same on PHP 7.4, 8.2
// and 8.3.
var Defaults = map[string]string{
	"display_errors":    "1",
	"log_errors":        "0",
	"expose_php":        "1",
	"allow_url_include": "0",
	"allow_url_fopen":   "1",
	"disable_functions": "",
	"open_basedir":      "",
}
