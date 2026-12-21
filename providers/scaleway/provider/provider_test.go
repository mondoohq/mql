// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/scaleway/connection"
	"go.mondoo.com/mql/types"
)

func TestParseCLI(t *testing.T) {
	// Synthetic: flag mapping; no target showed this.
	for _, env := range []string{connection.SCW_ACCESS_KEY_VAR, connection.SCW_SECRET_KEY_VAR, connection.SCW_PROFILE_VAR} {
		t.Setenv(env, "")
	}
	t.Setenv("SCW_CONFIG_PATH", filepath.Join(t.TempDir(), "missing.yaml"))
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "scaleway",
		Flags: map[string]*llx.Primitive{
			connection.OPTION_ACCESS_KEY:      llx.StringPrimitive("SCWXXXXXXXXXXXXXXXXX"),
			connection.OPTION_SECRET_KEY:      llx.StringPrimitive("secret"),
			connection.OPTION_ORGANIZATION_ID: llx.StringPrimitive("org"),
			connection.OPTION_PROJECT_ID:      llx.StringPrimitive("proj"),
			connection.OPTION_ZONES:           llx.ArrayPrimitive([]*llx.Primitive{llx.StringPrimitive("fr-par-1"), llx.StringPrimitive("nl-ams-1")}, types.String),
			connection.OPTION_REGIONS:         llx.ArrayPrimitive([]*llx.Primitive{llx.StringPrimitive("pl-waw")}, types.String),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, vault.CredentialType_password, conf.Credentials[0].Type)
	assert.Equal(t, "SCWXXXXXXXXXXXXXXXXX", conf.Credentials[0].User)
	assert.Equal(t, "org", conf.Options[connection.OPTION_ORGANIZATION_ID])
	assert.Equal(t, "proj", conf.Options[connection.OPTION_PROJECT_ID])
	assert.Equal(t, "fr-par-1,nl-ams-1", conf.Options[connection.OPTION_ZONES])
	assert.Equal(t, "pl-waw", conf.Options[connection.OPTION_REGIONS])

	// Without key flags, no credential is added and the environment is used.
	res, err = Init().ParseCLI(&plugin.ParseCLIReq{Connector: "scaleway"})
	require.NoError(t, err)
	assert.Empty(t, res.Asset.Connections[0].Credentials)

	// A named profile that cannot be read stops the scan.
	_, err = Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "scaleway",
		Flags:     map[string]*llx.Primitive{connection.OPTION_PROFILE: llx.StringPrimitive("staging")},
	})
	require.ErrorContains(t, err, `"staging"`)
}
