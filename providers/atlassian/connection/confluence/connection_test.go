// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package confluence

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Synthetic: a host without a scheme must become an https:// URL before the
// client probes it. Before the fix the bare host became a relative URL and the
// probe failed with "unsupported protocol scheme". Port 1 on the loopback
// refuses the connection, so the test needs no network.
func TestNewConnectionNormalizesBareHost(t *testing.T) {
	conf := &inventory.Config{Options: map[string]string{
		"host":       "127.0.0.1:1",
		"user":       "user@example.com",
		"user-token": "token",
	}}
	_, err := NewConnection(1, &inventory.Asset{}, conf)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "unsupported protocol scheme")
	assert.Contains(t, err.Error(), "https://127.0.0.1:1/wiki/")
}

func TestNewConnectionRejectsEmptyHost(t *testing.T) {
	t.Setenv("ATLASSIAN_HOST", "")
	_, err := NewConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{}})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "ATLASSIAN_HOST")
}
