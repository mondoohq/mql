// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shellhistory

import "strings"

// Word is a word of a command line.
type Word struct {
	// Start and End are the position in the command line, with quotes.
	Start, End int
	// Value is the word without quotes and escapes. Expansions are kept as
	// written.
	Value string
	// Operator is set for a control or redirection operator, such as | && < <<<.
	Operator bool
}

const operatorChars = "|&;<>()\n"

// Words splits a command line the way a POSIX shell does. History can hold
// anything, so there are no errors: a quote that is never closed is an
// ordinary character.
func Words(s string) []Word {
	var res []Word
	var value strings.Builder
	start := -1
	begin := func(i int) {
		if start < 0 {
			start = i
		}
	}
	end := func(i int) {
		if start >= 0 {
			res = append(res, Word{Start: start, End: i, Value: value.String()})
			value.Reset()
			start = -1
		}
	}
	unclosed := map[byte]bool{}

	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '\\' && i+1 < len(s):
			begin(i)
			if s[i+1] != '\n' {
				value.WriteByte(s[i+1])
			}
			i += 2
		case (c == '\'' || c == '"') && !unclosed[c]:
			n := closingQuote(s[i+1:], c)
			if n < 0 {
				unclosed[c] = true
				continue
			}
			begin(i)
			inner := s[i+1 : i+1+n]
			if c == '"' {
				inner = unescapeDouble.Replace(inner)
			}
			value.WriteString(inner)
			i += n + 2
		case c == '$' && strings.HasPrefix(s[i:], "$(") && !unclosed[c] || c == '`' && !unclosed[c]:
			n := SubstitutionEnd(s[i:])
			if n < 0 {
				// Do not look again: the work has to stay linear.
				unclosed[c] = true
				begin(i)
				value.WriteByte(c)
				i++
				continue
			}
			begin(i)
			value.WriteString(s[i : i+n])
			i += n
		case c == ' ' || c == '\t' || c == '\r':
			end(i)
			i++
		case strings.IndexByte(operatorChars, c) >= 0:
			end(i)
			j := i + 1
			for j < len(s) && s[j] == c && c != '(' && c != ')' {
				j++
			}
			res = append(res, Word{Start: i, End: j, Value: s[i:j], Operator: true})
			i = j
		default:
			begin(i)
			value.WriteByte(c)
			i++
		}
	}
	end(len(s))
	return res
}

var unescapeDouble = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\$`, `$`, "\\`", "`", "\\\n", "")

func closingQuote(s string, quote byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && quote == '"' {
			i++
		} else if s[i] == quote {
			return i
		}
	}
	return -1
}

// SubstitutionEnd returns the length of the $(...) or `...` that s starts with,
// or -1 when it starts with neither.
func SubstitutionEnd(s string) int {
	if !strings.HasPrefix(s, "`") && !strings.HasPrefix(s, "$(") {
		return -1
	}
	if s[0] == '`' {
		if n := strings.IndexByte(s[1:], '`'); n >= 0 {
			return n + 2
		}
		return -1
	}
	depth := 0
	unclosed := false
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\'', '"':
			if unclosed {
				continue
			}
			if n := closingQuote(s[i+1:], s[i]); n >= 0 {
				i += n + 1
			} else {
				unclosed = true
			}
		case '\\':
			i++
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}
