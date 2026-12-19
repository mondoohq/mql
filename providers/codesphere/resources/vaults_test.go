// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: vault names are unique only within a resource group.
func TestVaultID(t *testing.T) {
	assert.Equal(t, "12/prod", vaultID(12, "prod"))
	assert.NotEqual(t, vaultID(12, "prod"), vaultID(13, "prod"))
}
