// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/tencentcloud/connection"
)

func parse(t *testing.T, flags map[string]string) (*plugin.ParseCLIRes, error) {
	t.Helper()
	req := &plugin.ParseCLIReq{Connector: "tencentcloud", Flags: map[string]*llx.Primitive{}}
	for k, v := range flags {
		req.Flags[k] = llx.StringPrimitive(v)
	}
	return Init().ParseCLI(req)
}

func TestParseCLIWorkloadIdentity(t *testing.T) {
	// Synthetic: command lines with and without workload identity flags; no target showed this.
	t.Setenv(connection.EnvSecretID, "env-id")
	t.Setenv(connection.EnvSecretKey, "env-key")
	t.Setenv(connection.EnvSecurityToken, "")

	res, err := parse(t, map[string]string{
		"oidc-provider-id":    "github",
		"role-arn":            "qcs::cam::uin/100000000001:roleName/mql-readonly",
		"identity-token-file": "/run/token",
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "github", conf.Options[connection.OptionOIDCProviderID])
	assert.Equal(t, "qcs::cam::uin/100000000001:roleName/mql-readonly", conf.Options[connection.OptionRoleArn])
	assert.Equal(t, "/run/token", conf.Options[connection.OptionIdentityTokenFile])
	assert.Empty(t, conf.Options[connection.OptionSecretID], "the environment key is not read with workload identity flags")
	assert.Empty(t, conf.Credentials)

	for _, static := range []string{"secret-id", "secret-key", "security-token"} {
		_, err = parse(t, map[string]string{"role-arn": "qcs::cam::uin/1:roleName/r", static: "x"})
		assert.Error(t, err, "--%s with a workload identity flag", static)
	}

	res, err = parse(t, map[string]string{})
	require.NoError(t, err)
	conf = res.Asset.Connections[0]
	assert.Equal(t, "env-id", conf.Options[connection.OptionSecretID], "without workload identity flags the environment key is read")
	assert.Len(t, conf.Credentials, 1)
}
