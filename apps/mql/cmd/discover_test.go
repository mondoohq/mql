// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"io"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Synthetic: a platform name with control characters; no target showed this.
func TestPrintPlatformSummary(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	stdout := os.Stdout
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = stdout })

	printPlatformSummary([]*inventory.Asset{
		{Platform: &inventory.Platform{Name: "ubuntu"}},
		{Platform: &inventory.Platform{Name: "ubuntu"}},
		{Platform: &inventory.Platform{Name: "a\x1b[2J"}},
	})
	require.NoError(t, w.Close())
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	assert.Equal(t, "Discovered assets:\na\\x1b[2J: 1\nubuntu: 2\n", string(out))
}
