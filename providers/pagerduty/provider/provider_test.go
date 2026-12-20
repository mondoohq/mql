// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
)

func TestParseCLI(t *testing.T) {
	s := Init()
	res, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "pagerduty",
		Flags: map[string]*llx.Primitive{
			"token":  llx.StringPrimitive("u+abcdef"),
			"region": llx.StringPrimitive("eu"),
		},
	})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Equal(t, "eu", conf.Options[connection.RegionOption])
	// the key travels as a credential, never as a plain option
	assert.NotContains(t, conf.Options, connection.TokenOption)
	assert.Equal(t, "u+abcdef", conf.PasswordSecret(""))
}

func TestParseCLIRejectsUnknownRegion(t *testing.T) {
	s := Init()
	_, err := s.ParseCLI(&plugin.ParseCLIReq{
		Connector: "pagerduty",
		Flags:     map[string]*llx.Primitive{"region": llx.StringPrimitive("apac")},
	})
	assert.Error(t, err)
}
