// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ollama/connection"
)

func TestParseCLI(t *testing.T) {
	s := &Service{}

	t.Run("insecure flag disables certificate verification", func(t *testing.T) {
		res, err := s.ParseCLI(&plugin.ParseCLIReq{
			Connector: "ollama",
			Flags: map[string]*llx.Primitive{
				"host":     llx.StringPrimitive("https://ollama.example.com"),
				"insecure": llx.BoolPrimitive(true),
			},
		})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		assert.True(t, conf.Insecure)
		assert.Equal(t, "https://ollama.example.com", conf.Options[connection.HostOption])
	})

	t.Run("verification stays on without the flag", func(t *testing.T) {
		res, err := s.ParseCLI(&plugin.ParseCLIReq{Connector: "ollama"})
		require.NoError(t, err)
		assert.False(t, res.Asset.Connections[0].Insecure)
	})

	t.Run("an explicit false keeps verification on", func(t *testing.T) {
		res, err := s.ParseCLI(&plugin.ParseCLIReq{
			Connector: "ollama",
			Flags:     map[string]*llx.Primitive{"insecure": llx.BoolPrimitive(false)},
		})
		require.NoError(t, err)
		assert.False(t, res.Asset.Connections[0].Insecure)
	})
}
