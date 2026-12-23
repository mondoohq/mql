// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package crontab

import (
	"math"
	"strconv"
	"strings"
)

// DebianCronLoads reports whether Debian's cron (the cron package of Debian
// and Ubuntu, Vixie cron 3.0pl1 with Debian's patches) loads the crontab with
// this content. load_user in its user.c stops at the first entry load_entry
// cannot parse, logs "Syntax error, this crontab file will be ignored", and
// runs nothing from the file, not even the entries before that line.
//
// The checks follow load_env (env.c), which decides whether a line is a
// variable assignment, and load_entry, get_list, get_range and get_number
// (entry.c), which parse the schedule. What they reject:
//
//   - a value outside the field's range (minute 0-59, hour 0-23, day of
//     month 1-31, month 1-12, day of week 0-7) at either end of a range
//   - a step of zero, or a step after a single value (`1/20`)
//   - a value that is neither digits nor, for month and day of week, a
//     three-letter name (`monday`, `0x5`, `-5`, cronie's `-` prefix)
//   - an empty list element (`1,`) or fewer than five fields
//   - an @ keyword other than reboot, yearly, annually, monthly, weekly,
//     daily, midnight and hourly (compared case-sensitively)
//   - in a system crontab, a user name not followed by a blank on the line
//   - in a user crontab, a command that starts with '*' (a sixth time field)
//   - a command of 999 bytes or more
//
// Characters after a valid element up to the next blank are skipped, so
// `5;` reads as 5 and `*/5/2` as */5. A range whose start is above its end
// (`5-3`) is accepted and never runs. Whether the user of a system crontab
// entry exists (getpwnam) is not checked here.
//
// content must end with a newline; a file without one is ignored for that
// reason before any line is parsed.
//
// This is the cron of an architecture where C's plain char is signed, such as
// amd64. See DebianCronLoadsUnsignedChar for the others.
func DebianCronLoads(content string, hasUserField bool) bool {
	return debianCronLoads(content, hasUserField, debianCronEOF)
}

// DebianCronLoadsUnsignedChar is DebianCronLoads on an architecture where C's
// plain char is unsigned (see UnsignedChar). There get_list, get_range and
// get_number, which return char, turn EOF into 255, and load_entry no longer
// sees that a field did not parse: it skips to the next blank and reads on, so
// cron loads `-*/10 * * * * root cmd` and `1/20 * * * * root cmd`. When the
// invalid value ends at a blank (`60`, `*/0`, `monday`), that blank is already
// read and the field after it is skipped too. Every later field then moves up
// by one, and a system crontab is refused after all, because a word of the
// command is read as the user name.
func DebianCronLoadsUnsignedChar(content string, hasUserField bool) bool {
	return debianCronLoads(content, hasUserField, 0xff)
}

// UnsignedChar reports whether C's plain char is unsigned in the Linux ABI of
// the architecture, named as `uname -m`, dpkg or Go name it.
func UnsignedChar(arch string) bool {
	arch = strings.ToLower(arch)
	for _, prefix := range []string{"arm", "aarch64", "ppc", "powerpc", "s390", "riscv"} {
		if strings.HasPrefix(arch, prefix) {
			return true
		}
	}
	return false
}

func debianCronLoads(content string, hasUserField bool, invalid int) bool {
	content = strings.TrimSuffix(content, "\n")
	if content == "" {
		return true
	}
	for line := range strings.SplitSeq(content, "\n") {
		// skip_comments skips blank lines and lines whose first character
		// after spaces and tabs is '#'; only space and tab count as blanks
		line = strings.TrimLeft(line, " \t")
		if line == "" || line[0] == '#' {
			continue
		}
		if debianCronIsEnvLine(line) {
			continue
		}
		if !debianCronEntryLoads(line, hasUserField, invalid) {
			return false
		}
	}
	return true
}

// debianCronCommandMax is MAX_COMMAND in Debian cron's cron.h. load_entry
// takes a command of MAX_COMMAND-1 bytes as truncated and refuses it.
const debianCronCommandMax = 1000

// debianCronTempMax is MAX_TEMPSTR: get_number refuses a number or name of
// that many characters.
const debianCronTempMax = 1000

type debianCronField struct {
	low, high int
	names     []string
}

// debianCronFields are the five schedule fields with the bounds and names in
// Debian cron's cron.h (FIRST_*/LAST_*, MonthNames, DowNames). Day of week 7
// is Sunday, like 0, and so is the eighth name.
var debianCronFields = []debianCronField{
	{low: 0, high: 59},
	{low: 0, high: 23},
	{low: 1, high: 31},
	{low: 1, high: 12, names: []string{"Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"}},
	{low: 0, high: 7, names: []string{"Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"}},
}

var debianCronSpecials = map[string]bool{
	"reboot": true, "yearly": true, "annually": true, "monthly": true,
	"weekly": true, "daily": true, "midnight": true, "hourly": true,
}

const debianCronEOF = -1

// debianCronReader reads one crontab line, followed by its newline, a
// character at a time the way entry.c reads the file.
type debianCronReader struct {
	s string
	i int
	// invalid is what get_list, get_range and get_number return for a value
	// they refuse: EOF, or 255 where char is unsigned.
	invalid int
}

func (r *debianCronReader) get() int {
	if r.i >= len(r.s) {
		return debianCronEOF
	}
	c := int(r.s[r.i])
	r.i++
	return c
}

// debianCronEntryLoads reports whether load_entry parses the line, which has
// its leading blanks removed.
func debianCronEntryLoads(line string, hasUserField bool, invalid int) bool {
	r := &debianCronReader{s: line + "\n", invalid: invalid}
	ch := r.get()

	if ch == '@' {
		start := r.i
		for ch = r.get(); ch != ' ' && ch != '\t' && ch != '\n' && ch != debianCronEOF; ch = r.get() {
		}
		if !debianCronSpecials[r.s[start:r.i-1]] {
			return false // bad time specifier
		}
	} else {
		for _, field := range debianCronFields {
			if ch == '\n' {
				return false // the line ends before its last field
			}
			ch = debianCronList(r, field, ch)
			if ch == debianCronEOF {
				return false // bad minute, hour, day-of-month, month or day-of-week
			}
		}
		if hasUserField && r.i-1 != debianCronUserOffset(line) {
			return false // bad username: a refused field moved the others up
		}
	}

	for ch == ' ' || ch == '\t' {
		ch = r.get()
	}

	// ch is the first character of the user name or the command
	cmdStart := r.i - 1
	if hasUserField {
		// get_string(username, " \t") reads past the newline when no blank
		// follows the name on its line, and getpwnam then fails
		for ch != ' ' && ch != '\t' {
			if ch == '\n' || ch == debianCronEOF {
				return false // bad username or bad command
			}
			ch = r.get()
		}
		cmdStart = r.i
	} else if ch == '*' {
		return false // bad command
	}

	return len(line)-cmdStart < debianCronCommandMax-1
}

// debianCronUserOffset is where the word after the five schedule fields starts.
func debianCronUserOffset(line string) int {
	i := 0
	for range debianCronFields {
		for i < len(line) && line[i] != ' ' && line[i] != '\t' {
			i++
		}
		for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
			i++
		}
	}
	return i
}

// debianCronList is get_list: a comma-separated list of ranges, then
// anything up to the next blank is skipped, then the blanks. It returns
// debianCronEOF when the field does not parse.
func debianCronList(r *debianCronReader, field debianCronField, ch int) int {
	for {
		ch = debianCronRange(r, field, ch)
		if ch != ',' {
			break
		}
		ch = r.get()
	}
	if ch == debianCronEOF {
		return debianCronEOF
	}
	for ch != ' ' && ch != '\t' && ch != '\n' && ch != debianCronEOF {
		ch = r.get()
	}
	for ch == ' ' || ch == '\t' {
		ch = r.get()
	}
	return ch
}

// debianCronRange is get_range: `*`, a value, or a range of values, with an
// optional /step after `*` or a range. It returns r.invalid for a refused one.
func debianCronRange(r *debianCronReader, field debianCronField, ch int) int {
	var low, high int
	var ok bool
	if ch == '*' {
		low, high = field.low, field.high
		if ch = r.get(); ch == debianCronEOF {
			return r.invalid
		}
	} else {
		if ch, low, ok = debianCronNumber(r, field.low, field.names, ch); !ok {
			return r.invalid
		}
		if ch != '-' {
			// a step after a single value is unsupported
			if ch == '/' || low < field.low || low > field.high {
				return r.invalid
			}
			return ch
		}
		if ch = r.get(); ch == debianCronEOF {
			return r.invalid
		}
		if ch, high, ok = debianCronNumber(r, field.low, field.names, ch); !ok {
			return r.invalid
		}
	}

	if ch == '/' {
		var step int
		if ch = r.get(); ch == debianCronEOF {
			return r.invalid
		}
		// a step is a plain number, never a name
		if ch, step, ok = debianCronNumber(r, 0, nil, ch); !ok || step <= 0 {
			return r.invalid
		}
	}

	if low < field.low || low > field.high || high < field.low || high > field.high {
		return r.invalid
	}
	return ch
}

// debianCronNumber is get_number: the run of letters and digits at ch, read as
// one of names (case-insensitive, numbered from low) or as a decimal number.
func debianCronNumber(r *debianCronReader, low int, names []string, ch int) (int, int, bool) {
	var b strings.Builder
	allDigits := true
	for isASCIIAlnum(ch) {
		if b.Len()+1 >= debianCronTempMax {
			return ch, 0, false
		}
		b.WriteByte(byte(ch))
		if ch < '0' || ch > '9' {
			allDigits = false
		}
		ch = r.get()
	}
	s := b.String()
	if s == "" {
		return ch, 0, false
	}
	for i, name := range names {
		if strings.EqualFold(name, s) {
			return ch, i + low, true
		}
	}
	if !allDigits {
		return ch, 0, false
	}
	return ch, debianCronAtoi(s), true
}

// debianCronAtoi is glibc's atoi, (int)strtol(s, NULL, 10), on a string of
// digits: strtol saturates at LONG_MAX, and the conversion to a 32-bit int
// keeps the low bits. A minute of 99999999999 is out of range, while a step
// of */99999999999 wraps to 1215752191 and is accepted.
func debianCronAtoi(s string) int {
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		v = math.MaxInt64
	}
	return int(int32(v))
}

func isASCIIAlnum(ch int) bool {
	return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')
}

// Parser states of load_env
const (
	envNameI = iota
	envName
	envEq1
	envEq2
	envValueI
	envValue
	envFini
	envError
)

// debianCronIsEnvLine is load_env's decision whether a line (leading blanks
// removed) is a variable assignment: a name, optionally quoted, then '=' with
// optional whitespace around it, then a value, which when quoted may be
// followed only by whitespace. `FOO = bar` and `"A B"=1` are assignments,
// `A="x" y` is an entry and fails to parse as one.
func debianCronIsEnvLine(line string) bool {
	state := envNameI
	var quote byte
	i := 0
	for state != envError && i < len(line) {
		c := line[i]
		switch state {
		case envNameI, envValueI:
			if c == '\'' || c == '"' {
				quote = c
				i++
			}
			state++
		case envName, envValue:
			if quote != 0 {
				if c == quote {
					state++
					i++
					continue
				}
				if state == envName && c == '=' {
					state = envError
					continue
				}
			} else if state == envName {
				if isCSpace(c) {
					i++
					state++
					continue
				}
				if c == '=' {
					state++
					continue
				}
			}
			i++
		case envEq1:
			if c == '=' {
				state++
				quote = 0
			} else if !isCSpace(c) {
				state = envError
			}
			i++
		case envEq2, envFini:
			if isCSpace(c) {
				i++
			} else {
				state++
			}
		}
	}
	return state == envFini ||
		(state == envValue && quote == 0) ||
		(state == envEq2 && quote == 0)
}

// isCSpace is isspace in the C locale
func isCSpace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\v', '\f', '\r':
		return true
	}
	return false
}
