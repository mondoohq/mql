// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParseConsadm(t *testing.T) {
	// Measured: Solaris 11.4.97.233.1 x86, OCI, 2026-12-15. `consadm` and
	// `consadm -p` as root print nothing on a host without auxiliary consoles.
	assert.Empty(t, ParseConsadm(""))
	assert.NotNil(t, ParseConsadm(""), "no consoles is an empty list, not null")

	// Synthetic: two devices, as consadm(8) lists them one per line; the
	// measured host has a single serial port, which is the system console
	// and cannot be added as an auxiliary console.
	assert.Equal(t, []string{"/dev/term/a", "/dev/term/b"}, ParseConsadm("/dev/term/a\n /dev/term/b \n\n"))
}
