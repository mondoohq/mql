// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/oci/provider"
	"go.mondoo.com/mql/providers/oci/resources"
	"go.mondoo.com/mql/types"
)

func discoverFlag(targets ...string) *llx.Primitive {
	prims := make([]*llx.Primitive, len(targets))
	for i, t := range targets {
		prims[i] = llx.StringPrimitive(t)
	}
	return llx.ArrayPrimitive(prims, types.String)
}

func TestParseCLI_DiscoverFlag(t *testing.T) {
	tests := []struct {
		name     string
		flags    map[string]*llx.Primitive
		expected []string
	}{
		{
			name:     "no flag defaults to auto",
			flags:    map[string]*llx.Primitive{},
			expected: []string{resources.DiscoveryAuto},
		},
		{
			name: "single target",
			flags: map[string]*llx.Primitive{
				"discover": discoverFlag(resources.DiscoveryUsers),
			},
			expected: []string{resources.DiscoveryUsers},
		},
		{
			name: "multiple targets preserve order",
			flags: map[string]*llx.Primitive{
				"discover": discoverFlag(
					resources.DiscoveryUsers,
					resources.DiscoverySecurityLists,
					resources.DiscoveryBuckets,
				),
			},
			expected: []string{
				resources.DiscoveryUsers,
				resources.DiscoverySecurityLists,
				resources.DiscoveryBuckets,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := provider.Init()
			res, err := svc.ParseCLI(&plugin.ParseCLIReq{
				Connector: "oci",
				Flags:     tc.flags,
			})
			require.NoError(t, err)
			require.NotNil(t, res.Asset)
			require.Len(t, res.Asset.Connections, 1)

			conf := res.Asset.Connections[0]
			require.NotNil(t, conf.Discover, "Discover must be set so the provider runs discovery")
			assert.Equal(t, tc.expected, conf.Discover.Targets)
		})
	}
}

// --key-secret is the passphrase. With --key-path it rides on the key
// credential; on its own it is kept as a password credential so it can
// decrypt a key from OCI_CLI_KEY_CONTENT, OCI_CLI_KEY_FILE or the config file.
func TestParseCLI_KeySecret(t *testing.T) {
	parse := func(flags map[string]*llx.Primitive) []*vault.Credential {
		res, err := provider.Init().ParseCLI(&plugin.ParseCLIReq{Connector: "oci", Flags: flags})
		require.NoError(t, err)
		return res.Asset.Connections[0].Credentials
	}

	creds := parse(map[string]*llx.Primitive{
		"key-path":   llx.StringPrimitive("/keys/oci.pem"),
		"key-secret": llx.StringPrimitive("pass"),
	})
	require.Len(t, creds, 1)
	assert.Equal(t, vault.CredentialType_private_key, creds[0].Type)
	assert.Equal(t, "/keys/oci.pem", creds[0].PrivateKeyPath)
	assert.Equal(t, "pass", creds[0].Password)

	creds = parse(map[string]*llx.Primitive{"key-secret": llx.StringPrimitive("pass")})
	require.Len(t, creds, 1)
	assert.Equal(t, vault.CredentialType_password, creds[0].Type)
	assert.Equal(t, "pass", creds[0].Password)

	assert.Empty(t, parse(map[string]*llx.Primitive{"region": llx.StringPrimitive("us-ashburn-1")}))
}
