// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/hcp/connection"
)

func parse(t *testing.T, flags map[string]string) *inventory.Config {
	t.Helper()
	req := &plugin.ParseCLIReq{Connector: "hcp", Flags: map[string]*llx.Primitive{}}
	for k, v := range flags {
		req.Flags[k] = llx.StringPrimitive(v)
	}
	res, err := Init().ParseCLI(req)
	require.NoError(t, err)
	return res.Asset.Connections[0]
}

func clearHCPEnv(t *testing.T) {
	for _, k := range []string{"HCP_CLIENT_ID", "HCP_CLIENT_SECRET", "HCP_CRED_FILE", "HCP_ORGANIZATION_ID", "HCP_PROJECT_ID"} {
		t.Setenv(k, "")
	}
}

func TestParseCLIWorkloadIdentityFlags(t *testing.T) {
	clearHCPEnv(t)
	// An HCP_CLIENT_SECRET left in the environment must not collide with
	// explicit federation flags.
	t.Setenv("HCP_CLIENT_SECRET", "from-env")

	conf := parse(t, map[string]string{
		"workload-identity-provider": "iam/project/p/service-principal/s/workload-identity-provider/w",
		"identity-token-file":        "/var/run/token",
	})
	assert.Equal(t, "iam/project/p/service-principal/s/workload-identity-provider/w", conf.Options[connection.OptionWorkloadIdentityProvider])
	assert.Equal(t, "/var/run/token", conf.Options[connection.OptionIdentityTokenFile])
	assert.Empty(t, conf.Credentials)
}

func TestParseCLICredentialFileFromEnv(t *testing.T) {
	clearHCPEnv(t)
	t.Setenv("HCP_CRED_FILE", "/etc/hcp/cred_file.json")

	conf := parse(t, map[string]string{})
	assert.Equal(t, "/etc/hcp/cred_file.json", conf.Options[connection.OptionCredentialFile])

	// The flag wins over the environment.
	conf = parse(t, map[string]string{"credential-file": "./mine.json"})
	assert.Equal(t, "./mine.json", conf.Options[connection.OptionCredentialFile])

	// A client secret on the command line makes HCP_CRED_FILE irrelevant.
	conf = parse(t, map[string]string{"client-id": "id", "client-secret": "x"})
	assert.Empty(t, conf.Options[connection.OptionCredentialFile])
	assert.Len(t, conf.Credentials, 1)
}

func TestParseCLIClientSecretFromEnv(t *testing.T) {
	clearHCPEnv(t)
	t.Setenv("HCP_CLIENT_ID", "id")
	t.Setenv("HCP_CLIENT_SECRET", "from-env")

	conf := parse(t, map[string]string{})
	assert.Equal(t, "id", conf.Options[connection.OptionClientID])
	require.Len(t, conf.Credentials, 1)
	assert.Empty(t, conf.Options[connection.OptionCredentialFile])
}

func TestParseCLIGeography(t *testing.T) {
	clearHCPEnv(t)
	t.Setenv("HCP_GEOGRAPHY", "us")

	conf := parse(t, map[string]string{"client-id": "id", "geography": "eu"})
	assert.Equal(t, "eu", conf.Options[connection.OptionGeography])

	// The environment variable is read by the connection, not copied into
	// the asset's options.
	conf = parse(t, map[string]string{"client-id": "id"})
	_, ok := conf.Options[connection.OptionGeography]
	assert.False(t, ok)
}
