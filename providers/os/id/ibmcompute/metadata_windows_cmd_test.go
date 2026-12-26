// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package ibmcompute

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// The instance document nests objects three levels deep
// (network_interfaces[0].subnet). ConvertTo-Json's default depth of 2 prints
// those as "@{crn=...}" strings, which fail to decode into Instance.
func TestWindowsMetadataScriptsKeepNestedObjects(t *testing.T) {
	assert.Contains(t, windowsCurlCmd("token", "metadata/v1/instance"), "ConvertTo-Json -Depth 100 -Compress")
	assert.Contains(t, tokenURLWindows, "ConvertTo-Json -Depth 100 -Compress")
}

func TestWindowsCurlCmdQuoting(t *testing.T) {
	cmd := windowsCurlCmd("abc.DEF_-", "metadata/v1/instance")
	assert.Contains(t, cmd, `"Authorization" = "Bearer abc.DEF_-"`)

	// Synthetic: PowerShell expands $ inside double quotes.
	cmd = windowsCurlCmd("a$b", "metadata/v1/instance")
	assert.Contains(t, cmd, `"Authorization" = 'Bearer a$b'`)
}
