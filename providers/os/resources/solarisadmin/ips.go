// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"fmt"
	"net/url"
	"strings"
)

// ParseIpsProperties reads `pkg property -H` output: one property per
// line, the name padded with spaces to the longest name, one space, then the
// value as Python's str() prints it. An empty value leaves only the name.
func ParseIpsProperties(out string) (map[string]string, error) {
	res := map[string]string{}
	n := 0
	for line := range strings.SplitSeq(out, "\n") {
		n++
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			return nil, fmt.Errorf("pkg property: line %d has no property name", n)
		}
		name, value, _ := strings.Cut(line, " ")
		res[name] = strings.TrimSpace(value)
	}
	return res, nil
}

// ParsePythonList reads a list value as pkg prints it, Python's repr of a
// list of strings such as [] or ['a', "it's"]. A value that is not a list
// is an error.
func ParsePythonList(v string) ([]string, error) {
	v = strings.TrimSpace(v)
	if len(v) < 2 || v[0] != '[' || v[len(v)-1] != ']' {
		return nil, fmt.Errorf("not a list: %q", v)
	}
	res := []string{}
	s := strings.TrimSpace(v[1 : len(v)-1])
	for s != "" {
		q := s[0]
		if q != '\'' && q != '"' {
			return nil, fmt.Errorf("unquoted list item in %q", v)
		}
		var item strings.Builder
		i := 1
		closed := false
		for ; i < len(s); i++ {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				i++
				item.WriteByte(unescapePython(s[i]))
				continue
			}
			if c == q {
				closed = true
				i++
				break
			}
			item.WriteByte(c)
		}
		if !closed {
			return nil, fmt.Errorf("unterminated list item in %q", v)
		}
		res = append(res, item.String())
		s = strings.TrimSpace(s[i:])
		if s == "" {
			break
		}
		if s[0] != ',' {
			return nil, fmt.Errorf("expected a comma in %q", v)
		}
		s = strings.TrimSpace(s[1:])
	}
	return res, nil
}

func unescapePython(c byte) byte {
	switch c {
	case 'n':
		return '\n'
	case 't':
		return '\t'
	case 'r':
		return '\r'
	}
	return c
}

// IpsPublisher is one publisher of `pkg publisher -H -F tsv`, its rows
// grouped. Origins holds every origin, DisabledOrigins those whose STATUS
// is disabled. Proxies maps an origin or mirror URI to its PROXY column.
// Credentials in every URI are redacted.
type IpsPublisher struct {
	Name            string
	Enabled         bool
	Sticky          bool
	Syspub          bool
	Origins         []string
	DisabledOrigins []string
	Mirrors         []string
	Proxies         map[string]string
}

// ipsTsvColumns is the column count of `pkg publisher -F tsv`: PUBLISHER,
// STICKY, SYSPUB, ENABLED, TYPE, STATUS, URI, PROXY.
const ipsTsvColumns = 8

// ParseIpsPublishers reads `pkg publisher -H -F tsv` output, one row per
// origin or mirror URI and one row with empty TYPE and URI for a publisher
// that has neither, in publisher search order. ENABLED carries the
// publisher's state on each of its rows; a publisher is enabled when any
// of its rows says true. Errors name the line, never its content, which
// can carry a proxy password.
func ParseIpsPublishers(out string) ([]IpsPublisher, error) {
	res := []IpsPublisher{}
	idx := map[string]int{}
	n := 0
	for line := range strings.SplitSeq(out, "\n") {
		n++
		line = strings.TrimRight(line, "\r")
		if line == "" {
			continue
		}
		f := strings.Split(line, "\t")
		if len(f) != ipsTsvColumns {
			return nil, fmt.Errorf("pkg publisher: line %d has %d fields, expected %d", n, len(f), ipsTsvColumns)
		}
		name := f[0]
		if name == "" {
			return nil, fmt.Errorf("pkg publisher: line %d has no publisher name", n)
		}
		sticky, err := ipsBool(f[1], n, "STICKY")
		if err != nil {
			return nil, err
		}
		syspub, err := ipsBool(f[2], n, "SYSPUB")
		if err != nil {
			return nil, err
		}
		enabled, err := ipsBool(f[3], n, "ENABLED")
		if err != nil {
			return nil, err
		}
		i, ok := idx[name]
		if !ok {
			i = len(res)
			idx[name] = i
			res = append(res, IpsPublisher{
				Name:            name,
				Sticky:          sticky,
				Syspub:          syspub,
				Origins:         []string{},
				DisabledOrigins: []string{},
				Mirrors:         []string{},
				Proxies:         map[string]string{},
			})
		}
		p := &res[i]
		p.Enabled = p.Enabled || enabled
		typ, status, uri, proxy := f[4], f[5], RedactURI(f[6]), f[7]
		switch typ {
		case "origin":
			p.Origins = append(p.Origins, uri)
			if status == "disabled" {
				p.DisabledOrigins = append(p.DisabledOrigins, uri)
			}
		case "mirror":
			p.Mirrors = append(p.Mirrors, uri)
		case "":
			continue
		default:
			return nil, fmt.Errorf("pkg publisher: line %d has an unknown TYPE", n)
		}
		if proxy != "" && proxy != "-" {
			p.Proxies[uri] = redactURIList(proxy)
		}
	}
	return res, nil
}

func ipsBool(v string, line int, column string) (bool, error) {
	switch v {
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("pkg publisher: line %d has %s other than true or false", line, column)
}

// RedactURI replaces the userinfo of a URI with xxxxx, such as
// http://xxxxx@proxy:3128: a user alone can be a token. A value that does
// not parse is still redacted when its authority holds an @. A value
// without userinfo is returned unchanged.
func RedactURI(v string) string {
	u, err := url.Parse(v)
	if err == nil {
		if u.User == nil {
			return v
		}
		u.User = url.User("xxxxx")
		return u.String()
	}
	scheme, rest, ok := strings.Cut(v, "://")
	if !ok {
		return v
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority := rest[:end]
	at := strings.LastIndex(authority, "@")
	if at < 0 {
		return v
	}
	return scheme + "://xxxxx" + rest[at:]
}

// redactURIList redacts each URI of a list pkg joins with ", ".
func redactURIList(v string) string {
	parts := strings.Split(v, ", ")
	for i, p := range parts {
		parts[i] = RedactURI(p)
	}
	return strings.Join(parts, ", ")
}
