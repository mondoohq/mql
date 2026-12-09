// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Synthetic: connections scoped by each discovery option; the ids are made up.
func TestSubAssetPlatform(t *testing.T) {
	cases := []struct {
		option       string
		wantPlatform string
		wantSegment  string
		wantName     string
	}{
		{OptionFirewall, "hetzner-firewall", "/firewall/7", "Hetzner Firewall 7"},
		{OptionLoadBalancer, "hetzner-loadbalancer", "/loadbalancer/7", "Hetzner Load Balancer 7"},
		{OptionStorageBox, "hetzner-storagebox", "/storagebox/7", "Hetzner Storage Box 7"},
	}

	for _, tc := range cases {
		t.Run(tc.option, func(t *testing.T) {
			conn, err := NewHetznerConnection(0, &inventory.Asset{}, &inventory.Config{
				Options: map[string]string{OPTION_TOKEN: "test-token", tc.option: "7"},
			})
			require.NoError(t, err)

			platform, platformID, name := conn.SubAssetPlatform()
			require.NotNil(t, platform)
			assert.Equal(t, tc.wantPlatform, platform.Name)
			assert.Equal(t, conn.Identifier()+tc.wantSegment, platformID)
			assert.Equal(t, tc.wantName, name)
		})
	}

	t.Run("project connection", func(t *testing.T) {
		conn, err := NewHetznerConnection(0, &inventory.Asset{}, &inventory.Config{
			Options: map[string]string{OPTION_TOKEN: "test-token"},
		})
		require.NoError(t, err)

		platform, platformID, name := conn.SubAssetPlatform()
		assert.Nil(t, platform)
		assert.Empty(t, platformID)
		assert.Empty(t, name)
	})
}
