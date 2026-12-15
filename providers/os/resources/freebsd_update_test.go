// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseFreebsdUpdateWorkDir(t *testing.T) {
	t.Run("stock", func(t *testing.T) {
		// Measured: FreeBSD 14.3-RELEASE-p16 EC2 AMI, 2026-12-15, the stock
		// /etc/freebsd-update.conf, which leaves WorkDir commented out.
		raw, err := os.ReadFile("testdata/freebsd-update/freebsd-update.conf")
		require.NoError(t, err)
		assert.Equal(t, "", parseFreebsdUpdateWorkDir(string(raw)))
	})

	tests := map[string]struct {
		content string
		want    string
	}{
		// Synthetic: an uncommented WorkDir with a trailing comment and extra spacing.
		"set": {
			content: "Components world kernel\n\tWorkDir   /var/tmp/fbsdu   # local disk\n",
			want:    "/var/tmp/fbsdu",
		},
		// Synthetic: freebsd-update rejects a second WorkDir, so the first is kept.
		"first wins": {
			content: "WorkDir /a\nWorkDir /b\n",
			want:    "/a",
		},
		// Synthetic: option names are case-sensitive and need a value.
		"wrong case and no value": {
			content: "workdir /a\nWorkDir\n",
			want:    "",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, parseFreebsdUpdateWorkDir(tc.content))
		})
	}
}

func TestFreebsdUpdateInstallLink(t *testing.T) {
	// Measured: FreeBSD 14.3-RELEASE EC2, 2026-12-15, `echo / | sha256 -q`
	// and the link `freebsd-update fetch` left in /var/db/freebsd-update.
	assert.Equal(t, "f465c3739385890c221dff1a05e578c6cae0d0430e46996d319db7439f884336-install", freebsdUpdateInstallLink("/"))
}
