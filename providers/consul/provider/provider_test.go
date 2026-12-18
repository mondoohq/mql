// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/consul/connection"
)

func TestParseCLITLSSkipVerify(t *testing.T) {
	parse := func(t *testing.T, flags map[string]*llx.Primitive) map[string]string {
		res, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: "consul", Flags: flags})
		require.NoError(t, err)
		return res.Asset.Connections[0].Options
	}

	// Measured: cnspec 14.11.2 against Consul 2.1.1, 2026-12-18. The CLI sends
	// --tls-skip-verify as a bool primitive; copied as text it became "\x01"
	// and the connection failed with "invalid value for tls-skip-verify".
	t.Run("set", func(t *testing.T) {
		opts := parse(t, map[string]*llx.Primitive{
			connection.OptionAddress:       llx.StringPrimitive("https://127.0.0.1:8501"),
			connection.OptionTLSSkipVerify: llx.BoolPrimitive(true),
		})
		assert.Equal(t, "true", opts[connection.OptionTLSSkipVerify])
		assert.Equal(t, "https://127.0.0.1:8501", opts[connection.OptionAddress])
	})

	// Synthetic: the flag's default, false; no target showed this.
	t.Run("false", func(t *testing.T) {
		opts := parse(t, map[string]*llx.Primitive{
			connection.OptionTLSSkipVerify: llx.BoolPrimitive(false),
		})
		assert.Equal(t, "false", opts[connection.OptionTLSSkipVerify])
	})

	// Synthetic: no flag at all leaves the option unset; no target showed this.
	t.Run("absent", func(t *testing.T) {
		opts := parse(t, nil)
		_, ok := opts[connection.OptionTLSSkipVerify]
		assert.False(t, ok)
	})
}
