// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package logger

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: control characters and colors in the text of a log message; no
// target showed this.
func TestNewConsoleWriter_message(t *testing.T) {
	tests := []struct {
		name string
		msg  string
		want string
	}{
		{"control characters", "connected to a\x1b[2J\x1b]0;b\x07\rc\u009b", `connected to a\x1b[2J\x1b]0;b\x07\rc\u009b`},
		{"newline and tab", "2 errors:\n\t* a", "2 errors:\n\t* a"},
		{"colors", "using \x1b[38;2;1;2;3;1mspace\x1b[0m\x1b[K", "using \x1b[38;2;1;2;3;1mspace\x1b[0m\\x1b[K"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var buf bytes.Buffer
			l := NewConsoleWriter(&buf, true)
			l.Error().Msg(tt.msg)
			assert.Contains(t, buf.String(), " "+tt.want+"\n")
		})
	}
}

// Synthetic: control characters in the fields of a log message; no target
// showed this.
func TestNewConsoleWriter_fields(t *testing.T) {
	var buf bytes.Buffer
	l := NewConsoleWriter(&buf, true)
	l.Error().Str("title", "a\x1b[2J\u009b").Strs("names", []string{"b\x7f\u009b"}).Msg("ok")
	assert.Contains(t, buf.String(), `"a\x1b[2J\u009b"`)
	assert.Contains(t, buf.String(), `["b\x7f\u009b"]`)
}
