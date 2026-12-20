// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func TestPlatformInfoComesFromTheCatalog(t *testing.T) {
	clearEnv(t)
	conn, err := NewNamecheapConnection(1, &inventory.Asset{}, testConf(""))
	require.NoError(t, err)

	pf := conn.PlatformInfo()
	assert.Equal(t, "namecheap", pf.Name)
	assert.Equal(t, []string{"namecheap"}, pf.Family)
	assert.Equal(t, "api", pf.Kind)
	assert.Equal(t, "namecheap", pf.Runtime)
	assert.Equal(t, []string{"saas", "namecheap", "account", "apiuser"}, pf.TechnologyUrlSegments)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/namecheap/account/apiuser", conn.PlatformID())
}
