// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: `mql run cloudformation <dir>` used to fail with a bare
// "read <dir>: is a directory".
func TestCloudformationRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	asset := &inventory.Asset{Connections: []*inventory.Config{{
		Options: map[string]string{"path": dir},
	}}}
	_, err := NewCloudformationConnection(0, asset, &inventory.Config{})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "is a directory, the cloudformation provider reads a single template file")
	assert.False(t, plugin.IsNoMatchError(err), err)
}
