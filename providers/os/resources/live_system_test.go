// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

func TestHasNoRunningSystem(t *testing.T) {
	// Measured: cnspec 14.20.0 --discover all on a Docker host, 2026-12-11.
	// The container images and the containers read from an export had no
	// /proc at all ("lstat /proc: file does not exist").
	t.Run("image without /proc", func(t *testing.T) {
		mockFS := afero.NewMemMapFs()
		writeMemFSFile(t, mockFS, "/etc/os-release", []byte("ID=alpine\n"))
		conn := memFSRuntime(t, mockFS).Connection.(shared.Connection)
		assert.True(t, hasNoRunningSystem(conn))
	})

	// Synthetic: a mounted disk keeps /proc as an empty mount point; no
	// target showed this in the scan above.
	t.Run("disk with an empty /proc", func(t *testing.T) {
		mockFS := afero.NewMemMapFs()
		require.NoError(t, mockFS.MkdirAll("/proc", 0o555))
		conn := memFSRuntime(t, mockFS).Connection.(shared.Connection)
		assert.True(t, hasNoRunningSystem(conn))
	})

	// Synthetic: a filesystem connection to the root of a live host sees
	// procfs, and still reads interfaces and routes from it.
	t.Run("live root through a filesystem connection", func(t *testing.T) {
		mockFS := afero.NewMemMapFs()
		require.NoError(t, mockFS.MkdirAll("/proc/self", 0o555))
		conn := memFSRuntime(t, mockFS).Connection.(shared.Connection)
		assert.False(t, hasNoRunningSystem(conn))
	})

	// Synthetic: a connection that runs commands is a running system, even
	// where its filesystem has no /proc (a mock, or a Windows host).
	t.Run("connection that runs commands", func(t *testing.T) {
		conn, err := mock.New(0, &inventory.Asset{})
		require.NoError(t, err)
		assert.False(t, hasNoRunningSystem(conn))
	})
}
