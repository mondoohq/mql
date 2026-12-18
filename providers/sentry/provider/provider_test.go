// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/sentry/connection"
)

func TestParseCLI(t *testing.T) {
	t.Setenv(connection.EnvAuthToken, "")
	s := Init()

	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "sentry",
		Args:      []string{"from-arg"},
		Flags: map[string]*llx.Primitive{
			"token": llx.StringPrimitive("tok"),
			"url":   llx.StringPrimitive("https://de.sentry.io"),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "from-arg", conf.Options[connection.OptionOrganization])
	assert.Equal(t, "https://de.sentry.io", conf.Options[connection.OptionURL])
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, "tok", string(conf.Credentials[0].Secret))

	// The --organization flag wins over the argument, and the token comes
	// from the environment when no flag is given.
	t.Setenv(connection.EnvAuthToken, "env-tok")
	res, err = s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "sentry",
		Args:      []string{"from-arg"},
		Flags:     map[string]*llx.Primitive{"organization": llx.StringPrimitive("from-flag")},
	})
	require.NoError(t, err)
	conf = res.Asset.Connections[0]
	assert.Equal(t, "from-flag", conf.Options[connection.OptionOrganization])
	_, hasURL := conf.Options[connection.OptionURL]
	assert.False(t, hasURL)
	require.Len(t, conf.Credentials, 1)
	assert.Equal(t, "env-tok", string(conf.Credentials[0].Secret))
}
