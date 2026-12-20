// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tailscale/connection"
)

func TestParseCLI_IdentityTokenFile(t *testing.T) {
	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "tailscale",
		Flags: map[string]*llx.Primitive{
			connection.OPTION_CLIENT_ID:           llx.StringPrimitive("client"),
			connection.OPTION_IDENTITY_TOKEN_FILE: llx.StringPrimitive("/var/run/secrets/token"),
		},
	})
	require.NoError(t, err)
	require.Len(t, res.Asset.Connections, 1)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "/var/run/secrets/token", conf.Options[connection.OPTION_IDENTITY_TOKEN_FILE])
	assert.Equal(t, "client", conf.Options[connection.OPTION_CLIENT_ID])
	assert.Empty(t, conf.Credentials)
}
