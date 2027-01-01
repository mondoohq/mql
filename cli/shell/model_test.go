// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shell

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: an asset name with control characters; no target showed this.
func TestShellModel_assetInfoLine(t *testing.T) {
	m := &shellModel{theme: DefaultShellTheme}
	assert.Contains(t, m.assetInfoLine("asset.name", "web\x1b[2J\n01"), `web\x1b[2J\n01`)
	assert.Contains(t, m.assetInfoLine("asset.version", "24.04"), ": 24.04")
}
