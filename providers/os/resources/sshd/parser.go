// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sshd

import (
	"errors"
	"math"
	"strconv"
	"strings"
)

type SshdLine struct {
	key  string
	args string
}

// Key is the line's keyword as written, empty for a blank or comment line.
func (l SshdLine) Key() string { return l.key }

// Args is the line's argument string, with quoting removed.
func (l SshdLine) Args() string { return l.args }

// sshd_config keywords are case-insensitive, and ParseLine sees the raw
// keyword before it is canonicalized to its mixed-case form, so the lookup
// keys are stored lowercased and compared against the lowercased keyword.
var keysWithTimeValue = map[string]int{
	"clientaliveinterval": 1,
	"logingracetime":      1,
}

// ParseLine parses a single line of the sshd_config file
// A valid line contains a key. If the entire line is a
// comment, key will be empty. If the line could not be
// parsed, an error is returned.
//
// Note: The caller must provide only a single line.
func ParseLine(s []rune) (SshdLine, error) {
	l := SshdLine{}
	if len(s) == 0 {
		return l, nil
	}

	l.key, s = parseKeyword(s)

	var err error
	l.args, _, err = parseArgs(s)
	if err != nil {
		return l, err
	}

	if _, ok := keysWithTimeValue[strings.ToLower(l.key)]; ok {
		if secs, ok := convtime(l.args); ok {
			l.args = strconv.Itoa(secs)
		}
	}

	return l, nil
}

// convtime converts an sshd time value to seconds the way OpenSSH's
// convtime() in misc.c does. The value is a sequence of numbers, each
// followed by a unit (s, m, h, d or w, case-insensitive); a number without a
// unit, allowed only at the end, is seconds. "90", "1m30s", "1m30", "5M" and
// "1w2d" are all valid. ok is false for a value sshd rejects.
//
// OpenSSH 10 also accepts fractional seconds ("1.5s") and drops the fraction,
// and rejects a second seconds term ("1s30"), which OpenSSH 9 adds up. Both
// are accepted here, so every value some sshd version accepts is converted.
func convtime(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	total := 0.0
	for s != "" {
		i := strings.IndexFunc(s, func(r rune) bool { return (r < '0' || r > '9') && r != '.' })
		if i < 0 {
			i = len(s)
		}
		num := s[:i]
		s = s[i:]

		multiplier := 1.0
		if s != "" {
			switch s[0] {
			case 's', 'S':
			case 'm', 'M':
				multiplier = 60
			case 'h', 'H':
				multiplier = 60 * 60
			case 'd', 'D':
				multiplier = 24 * 60 * 60
			case 'w', 'W':
				multiplier = 7 * 24 * 60 * 60
			default:
				return 0, false
			}
			s = s[1:]
		}

		intPart, frac, hasFrac := strings.Cut(num, ".")
		if strings.Contains(frac, ".") || intPart+frac == "" {
			return 0, false
		}
		// Only seconds can be fractional, and the dot needs digits after it.
		if hasFrac && (multiplier > 1 || frac == "") {
			return 0, false
		}
		val, err := strconv.ParseFloat(num, 64)
		if err != nil {
			return 0, false
		}
		total += val * multiplier
		if total > math.MaxInt32 {
			return 0, false
		}
	}
	return int(total), true
}

func parseKeyword(s []rune) (string, []rune) {
	s = consumeWhitespace(s)

	i := 0
LOOP:
	for i < len(s) {
		switch s[i] {
		case '#':
			break LOOP
		case ' ', '\t', '\r', '\n', '=':
			break LOOP
		}
		i++
	}

	return string(s[0:i]), consumeEqualOrWhitespace(s[i:])
}

func parseArgs(s []rune) (string, []rune, error) {
	args := []string{}
LOOP:
	for len(s) > 0 {
		var arg string

		switch s[0] {
		case '#':
			break LOOP
		case '"':
			var err error
			arg, s, err = parseQuotedArg(s)
			if err != nil {
				return "", nil, err
			}
			args = append(args, arg)
		default:
			arg, s = parseArg(s)
			args = append(args, arg)
		}
	}

	return strings.Join(args, " "), s, nil
}

func parseArg(s []rune) (string, []rune) {
	i := 0
LOOP:
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
			break LOOP
		}
		i++
	}
	return string(s[0:i]), consumeWhitespace(s[i:])
}

var errUnexpectedEOF = errors.New("unexpected EOF")

func parseQuotedArg(s []rune) (string, []rune, error) {
	i := 1
LOOP:
	for {
		if i >= len(s) {
			return "", nil, errUnexpectedEOF
		}

		switch s[i] {
		case '\\':
			i++
			if i < len(s) && s[i] == '"' {
				i++
			}
		case '\r', '\n':
			return "", nil, errUnexpectedEOF
		case '"':
			i++
			break LOOP
		}
		i++
	}
	return string(s[0:i]), consumeWhitespace(s[i:]), nil
}

func consumeWhitespace(s []rune) []rune {
	for i := range s {
		switch s[i] {
		case ' ', '\t', '\r', '\n':
		default:
			return s[i:]
		}
	}
	return []rune{}
}

func consumeEqualOrWhitespace(s []rune) []rune {
	s = consumeWhitespace(s)
	if len(s) > 0 && s[0] == '=' {
		s = consumeWhitespace(s[1:])
	}
	return s
}
