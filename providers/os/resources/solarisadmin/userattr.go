// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"strings"
)

// UserAttrEntry is one line of a user_attr(5) file:
// user:qualifier:res1:res2:attr.
type UserAttrEntry struct {
	Name      string
	Qualifier string
	Res1      string
	Res2      string
	// Attributes holds each key=value pair of the attr field, unescaped.
	// The first pair that sets a key wins.
	Attributes map[string]string
}

// UserAttrFile is a parsed user_attr(5) file.
type UserAttrFile struct {
	Entries []UserAttrEntry
	// Malformed counts entries that do not have the five fields or no user name.
	Malformed int
}

// ParseUserAttr parses a user_attr(5) file. A line ending in an unescaped
// backslash continues on the next line. Lines whose first non-blank
// character is # are comments, as in the file Solaris ships. Fields are
// separated by unescaped colons, attr pairs by unescaped semicolons, and a
// key from its value by the first unescaped equals sign; a backslash
// escapes the character after it (user_attr(4) of Solaris 10 names colon,
// semicolon, equals, newline and backslash). A pair without an equals sign
// is ignored.
func ParseUserAttr(content string) UserAttrFile {
	res := UserAttrFile{}
	for _, line := range joinContinuations(content) {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || trimmed[0] == '#' {
			continue
		}
		fields := splitEscaped(line, ':')
		if len(fields) != 5 || unescape(fields[0]) == "" {
			res.Malformed++
			continue
		}
		e := UserAttrEntry{
			Name:       unescape(fields[0]),
			Qualifier:  unescape(fields[1]),
			Res1:       unescape(fields[2]),
			Res2:       unescape(fields[3]),
			Attributes: map[string]string{},
		}
		for _, pair := range splitEscaped(fields[4], ';') {
			kv := splitEscapedN(pair, '=', 2)
			if len(kv) != 2 {
				continue
			}
			key := strings.TrimSpace(unescape(kv[0]))
			if key == "" {
				continue
			}
			if _, seen := e.Attributes[key]; seen {
				continue
			}
			e.Attributes[key] = unescape(kv[1])
		}
		res.Entries = append(res.Entries, e)
	}
	return res
}

// UserAttrSource is a parsed user_attr file and its path.
type UserAttrSource struct {
	Path string
	File UserAttrFile
}

// UserAttr is the merged entry of one user or role.
type UserAttr struct {
	Name       string
	Attributes map[string]string
	// Paths lists the files that hold an entry for the user, in source order.
	Paths []string
}

// MergeUserAttr merges the entries of every source by user name. Sources
// are passed in precedence order, /etc/user_attr first: user_attr(5) merges
// the attributes of a user found in several files, /etc/user_attr taking
// precedence for conflicting attributes. For a key set in several places,
// the first source that sets it wins, and within a file the first entry.
// Users are returned in the order they first appear.
func MergeUserAttr(sources []UserAttrSource) []*UserAttr {
	byName := map[string]*UserAttr{}
	res := []*UserAttr{}
	for _, src := range sources {
		for _, e := range src.File.Entries {
			u, ok := byName[e.Name]
			if !ok {
				u = &UserAttr{Name: e.Name, Attributes: map[string]string{}}
				byName[e.Name] = u
				res = append(res, u)
			}
			if len(u.Paths) == 0 || u.Paths[len(u.Paths)-1] != src.Path {
				u.Paths = append(u.Paths, src.Path)
			}
			for k, v := range e.Attributes {
				if _, seen := u.Attributes[k]; !seen {
					u.Attributes[k] = v
				}
			}
		}
	}
	return res
}

// joinContinuations splits content into logical lines, joining a line that
// ends in an unescaped backslash with the next one.
func joinContinuations(content string) []string {
	lines := []string{}
	var cur strings.Builder
	continued := false
	for raw := range strings.SplitSeq(content, "\n") {
		raw = strings.TrimRight(raw, "\r")
		if trailingBackslashes(raw)%2 == 1 {
			cur.WriteString(raw[:len(raw)-1])
			continued = true
			continue
		}
		cur.WriteString(raw)
		lines = append(lines, cur.String())
		cur.Reset()
		continued = false
	}
	if continued {
		lines = append(lines, cur.String())
	}
	return lines
}

func trailingBackslashes(s string) int {
	n := 0
	for i := len(s) - 1; i >= 0 && s[i] == '\\'; i-- {
		n++
	}
	return n
}

// splitEscaped splits s at every sep that no backslash escapes, keeping
// the escapes in the parts.
func splitEscaped(s string, sep byte) []string {
	return splitEscapedN(s, sep, -1)
}

func splitEscapedN(s string, sep byte, n int) []string {
	parts := []string{}
	start := 0
	for i := 0; i < len(s); i++ {
		if n > 0 && len(parts) == n-1 {
			break
		}
		switch s[i] {
		case '\\':
			i++
		case sep:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// unescape removes the backslash in front of every escaped character.
func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}
