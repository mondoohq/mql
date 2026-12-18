// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package logindefs

import (
	"bufio"
	"io"
	"math"
	"strings"
	"unicode"

	"github.com/rs/zerolog/log"
)

// Entry is one setting line of login.defs.
type Entry struct {
	// Line is the line number, counted from 1.
	Line int
	Key  string
	// Value is the rest of the line after the key, as shadow reads it: see
	// parseLine.
	Value string
}

// Parse reads login.defs settings into a map; a later line of the same key
// replaces an earlier one.
func Parse(r io.Reader) map[string]string {
	res := map[string]string{}
	for _, e := range Entries(r) {
		res[e.Key] = e.Value
	}
	return res
}

// Entries reads the setting lines of login.defs in file order.
func Entries(r io.Reader) []Entry {
	var res []Entry

	scanner := bufio.NewScanner(r)
	// shadow reads login.defs with getline(3) and has no line limit; read
	// whole lines so a long value does not drop every key after it. With no
	// token limit the scanner can only fail on a read error; both callers pass
	// file content already held in memory, which cannot fail to read.
	scanner.Buffer(make([]byte, 0, 64*1024), math.MaxInt)
	line := 0
	for scanner.Scan() {
		line++
		if key, value, ok := parseLine(scanner.Text()); ok {
			res = append(res, Entry{Line: line, Key: key, Value: value})
		}
	}
	if err := scanner.Err(); err != nil {
		log.Warn().Err(err).Msg("login.defs could not be read to the end, settings after the failure are missing")
	}

	return res
}

// parseLine splits one line of login.defs the way def_load in shadow's
// getdef.c does. The key is the first field, ended by a space or tab. The
// value is the rest of the line without the blanks and double quotes that
// lead it, up to the next double quote or the end of the line, trailing
// white space removed. A # starts a comment only at the start of a line, so
// `PASS_MIN_DAYS 3 # c` has the value `3 # c`, which shadow then rejects as
// a number. A line with only a key sets nothing.
func parseLine(text string) (key string, value string, ok bool) {
	text = strings.TrimRightFunc(text, unicode.IsSpace)
	text = strings.TrimLeft(text, " \t")
	if text == "" || text[0] == '#' {
		return "", "", false
	}
	i := strings.IndexAny(text, " \t")
	if i < 0 {
		return "", "", false
	}
	key = text[:i]
	value = strings.TrimLeft(text[i+1:], " \t\"")
	if j := strings.IndexByte(value, '"'); j >= 0 {
		value = value[:j]
	}
	return key, value, true
}
