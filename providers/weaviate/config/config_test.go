// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The usage line names the host as a positional argument, and ParseCLI reads
// it from req.Args[0]. A connector without MaxArgs takes no positional
// argument, so `cnspec scan weaviate 127.0.0.1` failed with `unknown command
// "127.0.0.1"`. Measured: cnspec 14.22.0 with the released weaviate provider
// 14.3.3, 2026-12-19.
func TestConnectorAcceptsHostArgument(t *testing.T) {
	require.Len(t, Config.Connectors, 1)
	c := Config.Connectors[0]
	assert.Equal(t, "weaviate [host]", c.Use)
	assert.Equal(t, uint(1), c.MaxArgs)
}
