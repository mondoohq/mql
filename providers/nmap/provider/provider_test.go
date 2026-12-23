// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// Measured: "nmap host" without a target made ParseCLI panic, 2026-12-23.
func TestParseCLISubCommandTarget(t *testing.T) {
	for _, command := range []string{"host", "domain"} {
		_, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: "nmap", Args: []string{command}})
		assert.ErrorContains(t, err, "missing target")

		res, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: "nmap", Args: []string{command, "192.0.2.1"}})
		require.NoError(t, err)
		assert.Equal(t, "192.0.2.1", res.Asset.Connections[0].Host)
		assert.Equal(t, command, res.Asset.Connections[0].Options["search"])
	}
}
