// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestConvertToUtf8Encoding(t *testing.T) {
	// 80 ASCII file names, one per line, as Get-ChildItem -Name prints them:
	// well over the 1024 bytes charset detection looks at.
	var listing strings.Builder
	for i := range 80 {
		fmt.Fprintf(&listing, "file-%03d.txt\r\n", i)
	}
	require.Greater(t, listing.Len(), 1024)

	tests := []struct {
		name string
		in   []byte
		oem  int
		want string
	}{
		{
			// Measured: Windows Server 2016 and Windows 11 ja-JP, 2026-12-05.
			// files.find listing of C:\mqlfind (80 ASCII names, then
			// z-ソ表データ.txt). Unfixed mql returned z-ã‚½è¡¨ãƒ‡ãƒ¼ã‚¿.txt,
			// which is these UTF-8 bytes read as windows-1252.
			name: "Japanese after more than 1 KB of ASCII",
			in:   []byte(listing.String() + "z-ソ表データ.txt\r\n"),
			want: listing.String() + "z-ソ表データ.txt\r\n",
		},
		{
			// Measured: Windows Server 2016-2025 and Windows 10/11, fr-FR and
			// fr-CA, 2026-12-05. 1100 x A + é + ç; unfixed mql returned
			// ...AAÃ©Ã§.
			name: "accented Latin after more than 1 KB of ASCII",
			in:   []byte(strings.Repeat("A", 1100) + "éç\r\n"),
			want: strings.Repeat("A", 1100) + "éç\r\n",
		},
		{
			// Measured: every audit host, 2026-12-05. Corpus query
			// psLongUnicode: 1100 x a + é + 日.
			name: "accented Latin and CJK after more than 1 KB of ASCII",
			in:   []byte(strings.Repeat("a", 1100) + "é日"),
			want: strings.Repeat("a", 1100) + "é日",
		},
		{
			// Measured: fr-FR hosts, 2026-12-05. Short output decoded
			// correctly before the fix as well.
			name: "short non-ASCII output",
			in:   []byte("éçà  ’\r\n"),
			want: "éçà  ’\r\n",
		},
		{
			// Synthetic: [Text.Encoding]::UTF8 can write a byte order mark;
			// no target showed this.
			name: "UTF-8 byte order mark is dropped",
			in:   append([]byte{0xEF, 0xBB, 0xBF}, []byte("Données")...),
			want: "Données",
		},
		{
			// Measured: Windows Server 2025 de-DE, 2026-12-05.
			// powershell('w32tm /query /status').stdout; w32tm writes the OEM
			// code page 850 (ä = 0x84, ü = 0x81). Unfixed mql returned
			// Sekund„rreferenz - synchr. �ber (S)NTP.
			name: "console program output in the OEM code page",
			in:   []byte("Stratum: 4 (Sekund\x84rreferenz - synchr. \x81ber (S)NTP)\r\n"),
			oem:  850,
			want: "Stratum: 4 (Sekundärreferenz - synchr. über (S)NTP)\r\n",
		},
		{
			// Synthetic: UTF-16LE with a byte order mark; no target showed this.
			name: "UTF-16LE with byte order mark",
			in:   []byte{0xFF, 0xFE, 'h', 0, 0xE9, 0},
			want: "hé",
		},
		{
			name: "empty output",
			in:   []byte{},
			want: "",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			oemLookups := 0
			got, err := convertToUtf8Encoding(tc.in, func() int { oemLookups++; return tc.oem })
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			if utf8.Valid(tc.in) {
				assert.Zero(t, oemLookups, "valid UTF-8 must not look up the OEM code page")
			}
		})
	}
}
