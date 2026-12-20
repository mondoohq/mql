// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/alicloud/connection"
)

// Synthetic: flag parsing; no target involved.
func TestParseCLIWorkloadIdentityFlags(t *testing.T) {
	s := &Service{}
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "alicloud",
		Flags: map[string]*llx.Primitive{
			"oidc-provider-arn":   llx.StringPrimitive("acs:ram::1234567890:oidc-provider/github"),
			"role-arn":            llx.StringPrimitive("acs:ram::1234567890:role/mondoo-scan"),
			"identity-token-file": llx.StringPrimitive("/run/token"),
		},
	})
	require.NoError(t, err)
	opts := res.Asset.Connections[0].Options
	assert.Equal(t, "acs:ram::1234567890:oidc-provider/github", opts[connection.OptionOIDCProviderArn])
	assert.Equal(t, "acs:ram::1234567890:role/mondoo-scan", opts[connection.OptionRoleArn])
	assert.Equal(t, "/run/token", opts[connection.OptionIdentityTokenFile])
}
