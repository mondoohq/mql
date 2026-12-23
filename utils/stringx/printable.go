// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package stringx

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// IsControl reports whether r is a control character (C0, DEL or C1) or a
// character that changes the direction of the text around it. A terminal acts
// on these instead of showing them.
func IsControl(r rune) bool {
	switch {
	case unicode.IsControl(r):
		return true
	case r == '\u061c', r == '\u200e', r == '\u200f':
		return true
	case r >= '\u202a' && r <= '\u202e':
		return true
	case r >= '\u2066' && r <= '\u2069':
		return true
	}
	return false
}

// EscapeControl returns s with every control character written as a Go escape
// sequence, for example \x1b or \n, so that the result prints on one line and
// shows what it holds. A byte that is not valid UTF-8 is written as \xNN. All
// other text, including a backslash, stays as it is.
//
// Use it at the point where text is printed. Escape a value before color is
// added to it, because color is made of control characters too.
func EscapeControl(s string) string {
	return escapeControl(s, false)
}

// EscapeControlBlock is EscapeControl for text that may span several lines.
// Newlines and tabs stay, and CRLF becomes a newline.
func EscapeControlBlock(s string) string {
	return escapeControl(strings.ReplaceAll(s, "\r\n", "\n"), true)
}

func escapeControl(s string, block bool) string {
	var res strings.Builder
	// Everything before this position is in res already.
	done := 0
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		start := i
		i += size

		var escaped string
		switch {
		case r == utf8.RuneError && size == 1:
			escaped = fmt.Sprintf(`\x%02x`, s[start])
		case block && (r == '\n' || r == '\t'):
			continue
		case !IsControl(r):
			continue
		case r == '\n':
			escaped = `\n`
		case r == '\t':
			escaped = `\t`
		case r == '\r':
			escaped = `\r`
		case r < utf8.RuneSelf:
			escaped = fmt.Sprintf(`\x%02x`, r)
		default:
			escaped = fmt.Sprintf(`\u%04x`, r)
		}
		res.WriteString(s[done:start])
		res.WriteString(escaped)
		done = i
	}
	if done == 0 {
		return s
	}
	res.WriteString(s[done:])
	return res.String()
}
