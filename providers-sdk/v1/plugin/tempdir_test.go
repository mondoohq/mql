// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: the environment of a provider whose host moved the sockets to
// /dev/shm.
func TestRestoreTempDir(t *testing.T) {
	moved := func(value string, isSet bool) []string {
		return []string{"HOME=/h", "TMPDIR=/dev/shm", OriginalTempDirEnv + "=" + EncodeOriginalTempDir(value, isSet), "A=1"}
	}
	assert.Equal(t, []string{"HOME=/h", "A=1"}, RestoreTempDir(moved("", false)), "the user set no TMPDIR")
	assert.Equal(t, []string{"HOME=/h", "A=1", "TMPDIR="}, RestoreTempDir(moved("", true)))
	assert.Equal(t, []string{"HOME=/h", "A=1", "TMPDIR=/ro"}, RestoreTempDir(moved("/ro", true)))

	untouched := []string{"HOME=/h", "TMPDIR=/tmp/u"}
	assert.Equal(t, untouched, RestoreTempDir(untouched))
}
