// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDecodeCommandOutput(t *testing.T) {
	tests := []struct {
		name      string
		out       []byte
		isWindows bool
		codePage  int
		want      string
	}{
		{
			// Measured: Windows Server 2025 26100 fr-CA (OEMCP 850, ACP 1252),
			// 2026-12-06, `net user`: the row with the local user Hélène Côté.
			name:      "net user, OEM 850",
			out:       []byte{0x48, 0x82, 0x6c, 0x8a, 0x6e, 0x65, 0x20, 0x43, 0x93, 0x74, 0x82},
			isWindows: true,
			codePage:  850,
			want:      "Hélène Côté",
		},
		{
			// Measured: same host, `w32tm /query /status`, first line. 0xff is
			// the no-break space French puts before a colon.
			name:      "w32tm, OEM 850",
			out:       []byte("Indicateur de d\x82rive\xff: 0"),
			isWindows: true,
			codePage:  850,
			want:      "Indicateur de dérive : 0",
		},
		{
			// Measured: Windows Server 2025 26100 ja-JP (OEMCP 932), 2026-12-06,
			// `net user`: the local user 山田ソ表. The second byte of ソ and 表
			// is 0x5C, a backslash in ASCII.
			name:      "net user, OEM 932",
			out:       []byte{0x8e, 0x52, 0x93, 0x63, 0x83, 0x5c, 0x95, 0x5c},
			isWindows: true,
			codePage:  932,
			want:      "山田ソ表",
		},
		{
			// Measured: same host, `w32tm /query /status`, first line.
			name:      "w32tm, OEM 932",
			out:       []byte{0x89, 0x5b, 0x83, 0x43, 0x83, 0x93, 0x83, 0x57, 0x83, 0x50, 0x81, 0x5b, 0x83, 0x5e, 0x81, 0x5b, 0x3a, 0x20, 0x30, 0x20, 0x28, 0x8c, 0x78, 0x8d, 0x90, 0x82, 0xc8, 0x82, 0xb5, 0x29},
			isWindows: true,
			codePage:  932,
			want:      "閏インジケーター: 0 (警告なし)",
		},
		{
			// Synthetic: UTF-8 output (PowerShell's own) is kept as it is.
			name:      "valid UTF-8",
			out:       []byte("Hélène Côté 山田ソ表"),
			isWindows: true,
			codePage:  850,
			want:      "Hélène Côté 山田ソ表",
		},
		{
			// Synthetic: outside Windows the bytes are taken as they are.
			name:     "not Windows",
			out:      []byte{0x48, 0x82},
			codePage: 850,
			want:     string([]byte{0x48, 0x82}),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			called := false
			got := decodeCommandOutput(tt.out, tt.isWindows, func() int { called = true; return tt.codePage })
			assert.Equal(t, tt.want, got)
			if !tt.isWindows {
				assert.False(t, called, "no code page lookup outside Windows")
			}
		})
	}
}
