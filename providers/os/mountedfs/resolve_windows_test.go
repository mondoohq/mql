// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package mountedfs

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: a UNC path; no target showed this. Split of the volume root
// `\\server\share\` makes no progress, so without the volume check this
// recursed until the stack overflowed.
func TestLeafPathVolumeName(t *testing.T) {
	fs := NewMountedFs(t.TempDir()).(*MountedFs)
	for _, name := range []string{`\\server\share\x`, `C:\x`} {
		_, _, err := fs.leafPath(name)
		require.NoError(t, err, name)
	}
	_, ok, err := fs.leafPath(`\\server\share\x`)
	require.NoError(t, err)
	assert.False(t, ok)

	// returning at all is the assertion: the result is SecureJoin's
	_, _ = fs.resolveDir(`\\server\share\`)
}
