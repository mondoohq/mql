// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shellhistory

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: command lines and their words by the POSIX quoting rules.
func TestWords(t *testing.T) {
	for in, want := range map[string][]string{
		"a  b\tc":              {"a", "b", "c"},
		`a'b c'"d e"\ f`:       {"ab cd e f"},
		`"a\"b\n" 'c\'`:        {`a"b\n`, `c\`},
		"a|b&&c;d>>e<<<f\ng":   {"a", "|", "b", "&&", "c", ";", "d", ">>", "e", "<<<", "f", "\n", "g"},
		"x=$(a 'b)' (c)) y":    {"x=$(a 'b)' (c))", "y"},
		"x=$(a (b) c) y `d e`": {"x=$(a (b) c)", "y", "`d e`"},
		"don't stop":           {"don't", "stop"},
		"$(open `tick":         {"$", "(", "open", "`tick"},
		"''":                   {""},
	} {
		var got []string
		for _, w := range Words(in) {
			got = append(got, w.Value)
			assert.LessOrEqual(t, w.End, len(in))
		}
		assert.Equal(t, want, got, in)
	}
	w := Words(`x 'a b'c`)[1]
	assert.Equal(t, `'a b'c`, `x 'a b'c`[w.Start:w.End])
}
