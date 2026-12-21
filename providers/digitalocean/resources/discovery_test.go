// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

func TestResolveDiscoveryTargets(t *testing.T) {
	for _, alias := range []string{connection.DiscoveryAuto, connection.DiscoveryAll} {
		got := resolveDiscoveryTargets([]string{alias})
		assert.Contains(t, got, connection.DiscoveryApps, alias)
		assert.Contains(t, got, connection.DiscoveryFunctions, alias)
		assert.Contains(t, got, connection.DiscoveryMicroDroplets, alias)
	}
	assert.Equal(t, []string{connection.DiscoveryApps}, resolveDiscoveryTargets([]string{connection.DiscoveryApps}))
}
