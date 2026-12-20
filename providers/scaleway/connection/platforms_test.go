// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPlatformCatalog(t *testing.T) {
	require.NotNil(t, PlatformByName("scaleway-organization"))
	assert.Nil(t, PlatformByName("scaleway"), "only catalog names resolve")

	// The asset's platform is applied from the catalog entry.
	p := (&ScalewayConnection{}).PlatformInfo()
	assert.Equal(t, "scaleway-organization", p.Name)
	assert.Equal(t, []string{"scaleway"}, p.Family)
	assert.Equal(t, "api", p.Kind)
	assert.Equal(t, "scaleway", p.Runtime)
}
