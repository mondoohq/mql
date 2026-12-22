// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"strings"
)

// hbaRule is one rule of server.host_based_authentication.configuration.
type hbaRule struct {
	position       int
	connectionType string
	databases      []string
	users          []string
	address        string
	method         string
	options        map[string]string
	line           string
}

func (r hbaRule) optionsAny() map[string]any {
	out := make(map[string]any, len(r.options))
	for k, v := range r.options {
		out[k] = v
	}
	return out
}

// redactedOption stands in for the value of an option that is or may be a
// credential.
const redactedOption = "***"

// ldapBindOption is the one known option whose value is a credential.
const ldapBindOption = "ldapbindpasswd"

// publicHBAOptions are the method options whose value is not a credential. An
// option in neither, such as one a later version adds, is redacted with its
// name.
var publicHBAOptions = map[string]struct{}{
	"include_realm":       {},
	"krb_realm":           {},
	"ldapbasedn":          {},
	"ldapbinddn":          {},
	"ldapgrouplistfilter": {},
	"ldapport":            {},
	"ldapsearchattribute": {},
	"ldapsearchfilter":    {},
	"ldapserver":          {},
	"ldaptls":             {},
	"map":                 {},
}

// parseHBA parses the host-based authentication configuration, which uses the
// pg_hba.conf syntax: one rule per line, "TYPE DATABASE USER [ADDRESS] METHOD
// [OPTION=VALUE ...]", where local rules have no address, databases and users
// are comma-separated lists, a token may be double-quoted, and "#" starts a
// comment. Lines CockroachDB would reject are skipped; the setting cannot hold
// them, because CockroachDB validates it when it is set. The value of an option
// not in publicHBAOptions is redacted, in the options and in the line.
func parseHBA(conf string) []hbaRule {
	rules := []hbaRule{}
	for raw := range strings.SplitSeq(conf, "\n") {
		tokens, written := hbaTokens(raw)
		if len(tokens) < 4 {
			continue
		}
		rule := hbaRule{
			position:       len(rules) + 1,
			connectionType: tokens[0],
			databases:      splitList(tokens[1]),
			users:          splitList(tokens[2]),
			options:        map[string]string{},
			line:           strings.TrimSpace(stripComment(raw)),
		}
		rest := tokens[3:]
		if rule.connectionType != "local" {
			if len(rest) < 2 {
				continue
			}
			rule.address = rest[0]
			rest = rest[1:]
			// An address may be an IP followed by a separate netmask.
			if !strings.Contains(rule.address, "/") && net.ParseIP(rule.address) != nil &&
				len(rest) > 1 && net.ParseIP(rest[0]) != nil {
				rule.address += " " + rest[0]
				rest = rest[1:]
			}
		}
		rule.method = rest[0]
		secret := false
		for i := len(tokens) - len(rest) + 1; i < len(tokens); i++ {
			// A comma outside quotes separates options, as it does databases.
			elements := splitUnquoted(written[i])
			for j, element := range elements {
				k, v, hidden := hbaOption(strings.ReplaceAll(element, `"`, ""))
				if hidden {
					elements[j] = v
					if k != "" {
						elements[j] = k + "=" + v
					}
					secret = true
				}
				if k == "" {
					k = v
				}
				if k != "" {
					rule.options[k] = v
				}
			}
			written[i] = strings.Join(elements, ",")
		}
		if secret {
			rule.line = strings.Join(written, " ")
		}
		rules = append(rules, rule)
	}
	return rules
}

// hbaOption splits an option into its name and value and redacts what may be a
// credential; hidden is whether it did. Text that does not start with a known
// name can be the rest of a badly quoted password, even when it contains "=",
// so all of it is redacted. So is a public option's value that goes on to name
// the password option.
func hbaOption(option string) (name, value string, hidden bool) {
	if option == "" {
		return "", "", false
	}
	name, value, ok := strings.Cut(option, "=")
	_, public := publicHBAOptions[name]
	if !ok || (!public && name != ldapBindOption) {
		return "", redactedOption, true
	}
	if value == "" {
		return name, "", false
	}
	if !public || strings.Contains(strings.ToLower(value), "passw") {
		return name, redactedOption, true
	}
	return name, value, false
}

// splitUnquoted splits a token on the commas outside double quotes, keeping
// the quotes.
func splitUnquoted(token string) []string {
	var parts []string
	start, inQuote := 0, false
	for i, c := range token {
		switch {
		case c == '"':
			inQuote = !inQuote
		case c == ',' && !inQuote:
			parts = append(parts, token[start:i])
			start = i + 1
		}
	}
	return append(parts, token[start:])
}

// stripComment removes a "#" comment that is not inside double quotes.
func stripComment(line string) string {
	inQuote := false
	for i, c := range line {
		switch c {
		case '"':
			inQuote = !inQuote
		case '#':
			if !inQuote {
				return line[:i]
			}
		}
	}
	return line
}

// hbaTokens splits a line into whitespace-separated tokens, keeping
// double-quoted runs together. tokens have the quotes dropped, written are the
// same tokens as they stand in the line.
func hbaTokens(line string) (tokens, written []string) {
	line = stripComment(line)
	var cur, raw strings.Builder
	inQuote, inToken := false, false
	for _, c := range line {
		switch {
		case c == '"':
			raw.WriteRune(c)
			inQuote = !inQuote
			inToken = true
		case !inQuote && (c == ' ' || c == '\t' || c == '\r'):
			if inToken {
				tokens, written = append(tokens, cur.String()), append(written, raw.String())
				cur.Reset()
				raw.Reset()
				inToken = false
			}
		default:
			cur.WriteRune(c)
			raw.WriteRune(c)
			inToken = true
		}
	}
	if inToken {
		tokens, written = append(tokens, cur.String()), append(written, raw.String())
	}
	return tokens, written
}

// splitList splits a comma-separated database or user list.
func splitList(s string) []string {
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
