// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/nmap/connection"
)

func TestSplitNetworks(t *testing.T) {
	tests := []struct {
		name     string
		value    string
		expected []string
	}{
		{"single", "10.0.0.0/24", []string{"10.0.0.0/24"}},
		{"comma separated", "10.0.0.0/24,10.0.1.0/24", []string{"10.0.0.0/24", "10.0.1.0/24"}},
		{"trims whitespace", "10.0.0.0/24, 10.0.1.0/24", []string{"10.0.0.0/24", "10.0.1.0/24"}},
		{"drops empty entries", "10.0.0.0/24,,", []string{"10.0.0.0/24"}},
		{"empty string", "", []string{}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.expected, splitNetworks(tt.value))
		})
	}
}

// Synthetic: a discovery config with and without a ports option; no target
// is needed to build the child asset.
func TestDiscoveredHostAsset(t *testing.T) {
	parent := &inventory.Config{
		Type:    "nmap",
		Options: map[string]string{"networks": "10.0.0.0/24", "ports": "22,443"},
	}

	a := discoveredHostAsset(parent, "10.0.0.5")
	require.Len(t, a.Connections, 1)
	child := a.Connections[0]
	assert.Equal(t, "10.0.0.5", a.Name)
	assert.Equal(t, "10.0.0.5", child.Host)
	assert.Equal(t, map[string]string{"search": "host", "ports": "22,443"}, child.Options)

	// The child connection must identify and detect as the host it names,
	// not as the organization asset every other host would also get.
	conn, err := connection.NewNmapConnection(1, a, child)
	require.NoError(t, err)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/nmap/host/10.0.0.5", conn.Identifier())
	pf, err := conn.PlatformInfo()
	require.NoError(t, err)
	assert.Equal(t, "nmap-host", pf.Name)

	other := discoveredHostAsset(parent, "10.0.0.6")
	otherConn, err := connection.NewNmapConnection(2, other, other.Connections[0])
	require.NoError(t, err)
	assert.NotEqual(t, conn.Identifier(), otherConn.Identifier())

	noPorts := discoveredHostAsset(&inventory.Config{Type: "nmap", Options: map[string]string{}}, "host.example")
	assert.Equal(t, map[string]string{"search": "host"}, noPorts.Connections[0].Options)
}
