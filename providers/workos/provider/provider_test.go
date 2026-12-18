// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Synthetic: --api-key wins over WORKOS_API_KEY, which is the fallback.
func TestParseCLIAPIKey(t *testing.T) {
	s := Init()
	t.Setenv("WORKOS_API_KEY", "key-from-env")

	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "workos",
		Flags:     map[string]*llx.Primitive{"api-key": llx.StringPrimitive("key-from-flag")},
	})
	require.NoError(t, err)
	creds := res.Asset.Connections[0].Credentials
	require.Len(t, creds, 1)
	assert.Equal(t, "key-from-flag", string(creds[0].Secret))

	res, err = s.ParseCLI(&plugin.ParseCLIReq{Connector: "workos"})
	require.NoError(t, err)
	creds = res.Asset.Connections[0].Credentials
	require.Len(t, creds, 1)
	assert.Equal(t, "key-from-env", string(creds[0].Secret))

	t.Setenv("WORKOS_API_KEY", "")
	res, err = s.ParseCLI(&plugin.ParseCLIReq{Connector: "workos"})
	require.NoError(t, err)
	assert.Empty(t, res.Asset.Connections[0].Credentials)
}
