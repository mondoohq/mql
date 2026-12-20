// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/duo/connection"
)

// Synthetic: the integration key and the secret key travel together on the
// credential, whether the key came from its flag or from the environment, so
// the pair survives a round trip through a vault or an inventory file.
func TestParseCLIKeepsIntegrationKeyOnCredential(t *testing.T) {
	s := Init()

	t.Setenv(connection.DUO_INTEGRATION_KEY_VAR, "DIFROMENVXXXXXXXXXXX")
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "duo",
		Flags: map[string]*llx.Primitive{
			connection.OPTION_API_HOSTNAME: llx.StringPrimitive("api-1234abcd.duosecurity.com"),
			connection.OPTION_SECRET_KEY:   llx.StringPrimitive("secret"),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, "DIFROMENVXXXXXXXXXXX", conf.Credentials[0].User)
	assert.Equal(t, "api-1234abcd.duosecurity.com", conf.Options[connection.OPTION_API_HOSTNAME])

	res, err = s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "duo",
		Flags: map[string]*llx.Primitive{
			connection.OPTION_INTEGRATION_KEY: llx.StringPrimitive("DIFROMFLAGXXXXXXXXXX"),
			connection.OPTION_SECRET_KEY:      llx.StringPrimitive("secret"),
		},
	})
	require.NoError(t, err)
	assert.Equal(t, "DIFROMFLAGXXXXXXXXXX", res.Asset.Connections[0].Credentials[0].User)
}
