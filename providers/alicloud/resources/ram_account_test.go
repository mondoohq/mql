// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRamConditionClaims(t *testing.T) {
	// Synthetic: the example value from the ims CustomConditionClaims
	// reference; no target showed this.
	assert.Equal(t,
		map[string]any{"groups": "array", "department": "string"},
		ramConditionClaims(new(`[{"Name":"groups","Format":"array"},{"Name":"department","Format":"string"}]`)))

	// Synthetic: an entry without a name cannot be matched by a policy and is
	// skipped; surrounding whitespace on the name is dropped.
	assert.Equal(t,
		map[string]any{"team": "string"},
		ramConditionClaims(new(`[{"Name":"","Format":"array"},{"Name":" team ","Format":"string"}]`)))

	// Synthetic: absent, empty and undecodable values read as no claims.
	assert.Empty(t, ramConditionClaims(nil))
	assert.Empty(t, ramConditionClaims(new("")))
	assert.Empty(t, ramConditionClaims(new("  ")))
	assert.Empty(t, ramConditionClaims(new("groups,department")))
	assert.Empty(t, ramConditionClaims(new("[]")))
}
