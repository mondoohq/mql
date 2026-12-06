// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package powershell

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDecodeLegacyOutput(t *testing.T) {
	tests := []struct {
		name     string
		in       []byte
		codePage int
		want     string
	}{
		{
			// Measured: Windows Server 2025 de-DE, 2026-12-05, w32tm /query
			// /status line in code page 850.
			name:     "code page 850",
			in:       []byte("Stratum: 4 (Sekund\x84rreferenz - synchr. \x81ber (S)NTP)\r\n"),
			codePage: 850,
			want:     "Stratum: 4 (Sekundärreferenz - synchr. über (S)NTP)\r\n",
		},
		{
			// Synthetic: Shift-JIS (code page 932) text whose trail bytes are
			// 0x5C, the backslash; no target output was captured.
			name:     "code page 932",
			in:       []byte{0x83, 0x5C, 0x95, 0x5C, '\r', '\n'},
			codePage: 932,
			want:     "ソ表\r\n",
		},
		{
			// Synthetic: a script that prints a UTF-8 string from PowerShell
			// and then runs a console program writing code page 850.
			name:     "UTF-8 line and OEM line in one output",
			in:       append([]byte("Müller\r\n"), []byte("\x81ber\r\n")...),
			codePage: 850,
			want:     "Müller\r\nüber\r\n",
		},
		{
			// Synthetic: the OEM code page could not be read; windows-1252 is
			// what mql used before it read the OEM code page.
			name:     "unknown code page decodes as windows-1252",
			in:       []byte{'D', 'o', 'n', 'n', 0xE9, 'e', 's'},
			codePage: 0,
			want:     "Données",
		},
		{
			name:     "last line without newline",
			in:       []byte("a\n\x84"),
			codePage: 850,
			want:     "a\nä",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, DecodeLegacyOutput(tc.in, tc.codePage))
		})
	}
}
