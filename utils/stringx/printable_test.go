// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package stringx_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/utils/stringx"
)

// Synthetic: every class of character that is escaped, and text that is not; no
// target showed this.
func TestEscapeControl(t *testing.T) {
	tests := []struct {
		name  string
		in    string
		line  string
		block string
	}{
		{"empty", "", "", ""},
		{"plain text", `Größe 日本 🤷 C:\new "x"`, `Größe 日本 🤷 C:\new "x"`, `Größe 日本 🤷 C:\new "x"`},
		{"newline and tab", "a\nb\tc", `a\nb\tc`, "a\nb\tc"},
		{"crlf", "a\r\nb", `a\r\nb`, "a\nb"},
		{"carriage return", "a\rb", `a\rb`, `a\rb`},
		{"escape", "\x1b[2Jx", `\x1b[2Jx`, `\x1b[2Jx`},
		{"nul, bell, del", "\x00\x07\x7f", `\x00\x07\x7f`, `\x00\x07\x7f`},
		{"c1", "a\u009b2Jb", `a\u009b2Jb`, `a\u009b2Jb`},
		{"text direction", "a\u202eb\u2066c\u200fd", `a\u202eb\u2066c\u200fd`, `a\u202eb\u2066c\u200fd`},
		{"not utf-8", "a\x9b\xffb", `a\x9b\xffb`, `a\x9b\xffb`},
		{"replacement character", "a\ufffdb", "a\ufffdb", "a\ufffdb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.line, stringx.EscapeControl(tt.in))
			assert.Equal(t, tt.block, stringx.EscapeControlBlock(tt.in))
		})
	}
}
