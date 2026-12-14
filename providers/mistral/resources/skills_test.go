// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: version numbers repeat across skills; no live account was checked.
func TestSkillVersionID(t *testing.T) {
	assert.NotEqual(t, skillVersionID("sk-1", 1), skillVersionID("sk-2", 1))
	assert.NotEqual(t, skillVersionID("sk-1", 1), skillVersionID("sk-1", 2))
	assert.Equal(t, "sk-1/versions/12", skillVersionID("sk-1", 12))
}
