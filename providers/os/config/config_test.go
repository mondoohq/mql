// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// The static platform list of the provider is what a consumer reads to know
// which platform names the provider can set on an asset. A Dockerfile asset
// has the platform "dockerfile", which the Dockerfile connection sets and no
// operating-system detector knows, so the list must name it too.
func TestConfigListsTheDockerfilePlatform(t *testing.T) {
	dockerfile := plugin.PlatformsByName(Config.Platforms)["dockerfile"]
	require.NotNil(t, dockerfile)
	assert.Equal(t, "Dockerfile", dockerfile.Title)
	assert.Equal(t, []string{"docker"}, dockerfile.Family)
	assert.Equal(t, []string{"code"}, dockerfile.Kind)
	assert.Equal(t, []string{"docker"}, dockerfile.Runtime)

	// The operating systems are still there.
	require.NotNil(t, plugin.PlatformsByName(Config.Platforms)["ubuntu"])
}
