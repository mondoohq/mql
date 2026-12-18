// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: the environment platform comes from the catalog entry.
func TestNewEnvironmentPlatform(t *testing.T) {
	pf := NewEnvironmentPlatform()
	assert.Equal(t, "workos", pf.Name)
	assert.Equal(t, []string{"workos"}, pf.Family)
	assert.Equal(t, "api", pf.Kind)
	assert.Equal(t, "workos", pf.Runtime)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/workos/environment/abc", PlatformID("abc"))
}
