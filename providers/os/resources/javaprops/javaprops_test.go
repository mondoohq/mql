// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package javaprops

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: java.util.Properties syntax; no target showed this.
func TestParseKeepsOrderAndRepeats(t *testing.T) {
	got := Parse("b=1\n# a=0\na : 2\\\n    3\nb 4\n! c=5\nd\\=e=6\n")
	assert.Equal(t, []Property{
		{Key: "b", Value: "1"},
		{Key: "a", Value: "23"},
		{Key: "b", Value: "4"},
		{Key: "d=e", Value: "6"},
	}, got)
}

// Synthetic: a commented line ending in a backslash does not continue.
func TestParseCommentDoesNotContinue(t *testing.T) {
	got := Parse("# x=1 \\\ny=2\n")
	assert.Equal(t, []Property{{Key: "y", Value: "2"}}, got)
}
