// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/akeyless/connection"
)

func TestParseCLIIdentityTokenFlags(t *testing.T) {
	// Synthetic: the identity token flags land in the connection options.
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{
		Connector: "akeyless",
		Flags: map[string]*llx.Primitive{
			connection.OPTION_ACCESS_TYPE:          llx.StringPrimitive("k8s"),
			connection.OPTION_ACCESS_ID:            llx.StringPrimitive("p-1"),
			connection.OPTION_IDENTITY_TOKEN_FILE:  llx.StringPrimitive("/run/sa-token"),
			connection.OPTION_K8S_AUTH_CONFIG_NAME: llx.StringPrimitive("k8s-conf"),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, map[string]string{
		connection.OPTION_ACCESS_TYPE:          "k8s",
		connection.OPTION_ACCESS_ID:            "p-1",
		connection.OPTION_IDENTITY_TOKEN_FILE:  "/run/sa-token",
		connection.OPTION_K8S_AUTH_CONFIG_NAME: "k8s-conf",
	}, conf.Options)
	assert.Empty(t, conf.Credentials)
}
