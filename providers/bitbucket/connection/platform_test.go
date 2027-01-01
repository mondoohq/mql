// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Synthetic: the catalog is written by hand, so these cases pin what the
// workspace asset carries against what cnspec policy lint will accept.
func TestPlatformCatalog(t *testing.T) {
	require.Len(t, Platforms, 1)
	pf := PlatformByName(PlatformWorkspace)
	require.NotNil(t, pf)
	assert.Equal(t, []string{"bitbucket"}, pf.Family)
	assert.Equal(t, []string{"api"}, pf.Kind)
	assert.Equal(t, []string{"bitbucket"}, pf.Runtime)
	assert.Nil(t, PlatformByName("bitbucket-repository"))
}

func TestNewWorkspacePlatform(t *testing.T) {
	pf := NewWorkspacePlatform()
	assert.Equal(t, PlatformWorkspace, pf.Name)
	assert.Equal(t, "Bitbucket Workspace", pf.Title)
	assert.Equal(t, []string{"bitbucket"}, pf.Family)
	assert.Equal(t, "api", pf.Kind)
	assert.Equal(t, "bitbucket", pf.Runtime)
}
