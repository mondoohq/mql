// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"io/fs"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestTraefikReadableBinary(t *testing.T) {
	// Measured: the stat of /proc/4920/exe over ssh on a Debian 13 host,
	// 2026-12-16, reported "lrwxr-xr-x": the followed link keeps its bit.
	assert.True(t, traefikReadableBinary(fs.ModeSymlink|0o755))
	// Synthetic: a plain binary, and the types that block or never end, also
	// behind a followed link.
	assert.True(t, traefikReadableBinary(0o755))
	assert.False(t, traefikReadableBinary(fs.ModeNamedPipe|0o644))
	assert.False(t, traefikReadableBinary(fs.ModeSymlink|fs.ModeNamedPipe|0o644))
	assert.False(t, traefikReadableBinary(fs.ModeDevice|fs.ModeCharDevice|0o666))
	assert.False(t, traefikReadableBinary(fs.ModeSocket|0o755))
	assert.False(t, traefikReadableBinary(fs.ModeDir|0o755))
}
