// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pam

import (
	"fmt"
	"strings"
)

type PamLine struct {
	PamType string
	Control string
	Module  string
	Options []any
	// IgnoreMissing is set by a leading '-' on the type (`-session optional
	// pam_systemd.so`): PAM skips the line without logging an error when the
	// module cannot be loaded. The '-' is not part of PamType.
	IgnoreMissing bool
}

// IsType reports whether token is a PAM module type (auth, account,
// password, session), optionally prefixed with '-'. PAM compares types
// case-insensitively.
func IsType(token string) bool {
	switch strings.ToLower(strings.TrimPrefix(token, "-")) {
	case "auth", "account", "password", "session":
		return true
	}
	return false
}

func ParseLine(line string) (*PamLine, error) {
	line = StripComments(line)

	if line == "" {
		return nil, nil
	}

	fields := tokenize(line)

	options := []any{}

	// check if we have @include
	if len(fields) == 2 && !fields[0].bracketed && fields[0].text == "@include" {
		return &PamLine{
			PamType: fields[0].text,
			Control: fields[1].text,
			Module:  "",
			Options: options,
		}, nil
	}

	if len(fields) < 3 {
		return &PamLine{}, fmt.Errorf("invalid pam entry: %s", line)
	}

	pamType, ignoreMissing := splitType(fields[0].text)
	// Control can either be one word or several contained in [] brackets
	control := fields[1].text
	if fields[1].bracketed {
		if !fields[1].closed {
			return &PamLine{}, fmt.Errorf("invalid pam entry: %s", line)
		}
		control = "[" + strings.Join(strings.Fields(control), " ") + "]"
	}
	module := fields[2].text
	for _, f := range fields[3:] {
		options = append(options, f.text)
	}

	pl := &PamLine{
		PamType:       pamType,
		Control:       control,
		Module:        module,
		Options:       options,
		IgnoreMissing: ignoreMissing,
	}
	return pl, nil
}

// splitType strips the leading '-' PAM accepts on a type and reports whether
// it was there.
func splitType(token string) (string, bool) {
	if len(token) > 1 && token[0] == '-' {
		return token[1:], true
	}
	return token, false
}

// token is one field of a PAM configuration line.
type token struct {
	// text is the field; for a bracketed field, what is between the brackets
	// with each `\]` turned into `]`
	text string
	// bracketed is set for a field that starts with '['
	bracketed bool
	// closed is set when a bracketed field ends in ']' rather than at the end
	// of the line
	closed bool
}

// tokenize splits a line into fields the way _pam_tokenize in libpam's
// pam_misc.c does, for the control and for each module argument. Fields are
// separated by blanks, except that a field starting with '[' runs to the
// first ']' not escaped as `\]`, blanks included, so `[badwords=foo bar]`
// is one argument, which the module receives as `badwords=foo bar`.
func tokenize(line string) []token {
	var res []token
	i := 0
	for {
		for i < len(line) && isPamDelimiter(line[i]) {
			i++
		}
		if i >= len(line) {
			return res
		}
		if line[i] != '[' {
			j := i
			for j < len(line) && !isPamDelimiter(line[j]) {
				j++
			}
			res = append(res, token{text: line[i:j]})
			i = j
			continue
		}

		var text strings.Builder
		closed := false
		for i++; i < len(line); i++ {
			if line[i] == ']' {
				closed = true
				i++
				break
			}
			if line[i] == '\\' && i+1 < len(line) && line[i+1] == ']' {
				i++
			}
			text.WriteByte(line[i])
		}
		res = append(res, token{text: text.String(), bracketed: true, closed: closed})
	}
}

// isPamDelimiter reports whether c separates fields: DELIMITERS in libpam's
// pam_private.h.
func isPamDelimiter(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n'
}

// Line is one configuration line of a PAM file.
type Line struct {
	// Number is the zero-based line of the file the configuration line
	// starts on.
	Number int
	Text   string
}

// Lines splits the content of a PAM file into configuration lines the way
// Linux-PAM reads them (_pam_assemble_line in libpam/pam_handlers.c, and
// _pam_line_assemble in pam_line.c since 1.7). A line that ends in a
// backslash, trailing blanks aside, continues on the next line, with the
// backslash replaced by a space. A line with a comment does not continue.
// Linux-PAM 1.7 ends a continued line at a blank or comment line, which is
// what joining it does here; 1.5 and older skip those lines and continue on
// the line after them.
func Lines(content string) []Line {
	physical := strings.Split(content, "\n")
	res := make([]Line, 0, len(physical))
	for i := 0; i < len(physical); i++ {
		start := i
		var text strings.Builder
		for {
			part := strings.TrimRight(physical[i], " \t\r")
			stripped := StripComments(part)
			continued := strings.HasSuffix(part, "\\") && stripped == strings.TrimLeft(part, " \t") && i+1 < len(physical)
			if !continued {
				text.WriteString(physical[i])
				break
			}
			text.WriteString(strings.TrimSuffix(part, "\\"))
			text.WriteByte(' ')
			i++
		}
		res = append(res, Line{Number: start, Text: text.String()})
	}
	return res
}

func StripComments(line string) string {
	// A '#' starts a comment only when it begins a token (start of line or
	// preceded by whitespace). A '#' embedded in a module option is part of
	// the option value and must be preserved.
	for idx := 0; idx < len(line); idx++ {
		if line[idx] == '#' && (idx == 0 || line[idx-1] == ' ' || line[idx-1] == '\t') {
			line = line[0:idx]
			break
		}
	}
	line = strings.Trim(line, " \t\r")
	return line
}
