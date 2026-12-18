// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFlattenObjectExpressionsLoop(t *testing.T) {
	// Synthetic: a property-level loop with a filter; no target showed this.
	entries := flattenObjectExpressions(`subnets: [for s in items: if (s.enabled) {
  name: s.name
  prefix: '10.0.0.0/24'
}]
tier: 'Hot'`, "")
	got := map[string]string{}
	for _, e := range entries {
		got[e.path] = e.raw
	}
	assert.Equal(t, map[string]string{
		"subnets[*].name":   "s.name",
		"subnets[*].prefix": "'10.0.0.0/24'",
		"tier":              "'Hot'",
	}, got)
}

func TestFlattenObjectExpressionsDeepNestingIsBounded(t *testing.T) {
	// Synthetic: nesting far past any real template.
	obj := strings.Repeat("a: { ", 20000) + "b: 1" + strings.Repeat(" }", 20000)
	var entries []propertyExpressionEntry
	withinBudget(t, 5*time.Second, func() {
		entries = flattenObjectExpressions(obj, "")
	})
	require.Len(t, entries, 1)
	// The top-level key plus one per level descended before the cap.
	assert.Equal(t, maxValueDepth+1, strings.Count(entries[0].path, "a"))

	arr := "a: " + strings.Repeat("[", 40000) + strings.Repeat("]", 40000)
	withinBudget(t, 5*time.Second, func() {
		entries = flattenObjectExpressions(arr, "")
	})
	assert.LessOrEqual(t, len(entries), 1)
}
