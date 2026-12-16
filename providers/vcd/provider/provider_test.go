// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestParseCLI(t *testing.T) {
	srv := Init()

	baseFlags := func() map[string]*llx.Primitive {
		return map[string]*llx.Primitive{
			"user":         llx.StringPrimitive("admin"),
			"host":         llx.StringPrimitive("vcd.example.com"),
			"organization": llx.StringPrimitive("tenant1"),
			"password":     llx.StringPrimitive("secret"),
		}
	}

	t.Run("defaults verify certificates", func(t *testing.T) {
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd", Flags: baseFlags()})
		require.NoError(t, err)
		require.Len(t, res.Asset.Connections, 1)
		conf := res.Asset.Connections[0]
		assert.False(t, conf.Insecure)
		assert.Equal(t, "vcd.example.com", conf.Host)
		assert.Equal(t, "admin", conf.Options["user"])
		assert.Equal(t, "tenant1", conf.Options["organization"])
		require.Len(t, conf.Credentials, 1)
		assert.Equal(t, "admin", conf.Credentials[0].User)
		assert.Equal(t, []byte("secret"), conf.Credentials[0].Secret)
	})

	t.Run("insecure true", func(t *testing.T) {
		flags := baseFlags()
		flags["insecure"] = llx.BoolPrimitive(true)
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd", Flags: flags})
		require.NoError(t, err)
		assert.True(t, res.Asset.Connections[0].Insecure)
	})

	t.Run("insecure false", func(t *testing.T) {
		flags := baseFlags()
		flags["insecure"] = llx.BoolPrimitive(false)
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd", Flags: flags})
		require.NoError(t, err)
		assert.False(t, res.Asset.Connections[0].Insecure)
	})
}
