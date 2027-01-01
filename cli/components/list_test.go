// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package components

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: list entries and a title with control characters; no target showed
// this.
func TestNewListModel_controlCharacters(t *testing.T) {
	m := NewListModel("Assets\x1b[2J", []string{"web\x1b[2J\n  2. db", "app"}, func(int) {})
	view := m.View()
	assert.Contains(t, view, `Assets\x1b[2J`)
	assert.Contains(t, view, `1. web\x1b[2J\n  2. db`)
	assert.Contains(t, view, "2. app")
}
