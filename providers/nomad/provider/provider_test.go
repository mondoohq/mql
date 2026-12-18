// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/nomad/connection"
)

func TestParseCLI(t *testing.T) {
	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "nomad",
		Args:      []string{"https://nomad.example.com:4646"},
		Flags: map[string]*llx.Primitive{
			"token":       llx.StringPrimitive("test-token"),
			"region":      llx.StringPrimitive("eu"),
			"namespace":   llx.StringPrimitive("prod"),
			"ca-cert":     llx.StringPrimitive("/ca.pem"),
			"client-cert": llx.StringPrimitive("/cli.pem"),
			"client-key":  llx.StringPrimitive("/cli-key.pem"),
			"insecure":    llx.BoolPrimitive(true),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, map[string]string{
		connection.OptionAddress:    "https://nomad.example.com:4646",
		connection.OptionRegion:     "eu",
		connection.OptionNamespace:  "prod",
		connection.OptionCACert:     "/ca.pem",
		connection.OptionClientCert: "/cli.pem",
		connection.OptionClientKey:  "/cli-key.pem",
		connection.OptionInsecure:   "true",
	}, conf.Options, "the token is never an option")
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, vault.CredentialType_password, conf.Credentials[0].Type)
	assert.Equal(t, "test-token", string(conf.Credentials[0].Secret))
}

func TestParseCLINoToken(t *testing.T) {
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: "nomad"})
	require.NoError(t, err)
	assert.Empty(t, res.Asset.Connections[0].Credentials)
	assert.Empty(t, res.Asset.Connections[0].Options)
}
