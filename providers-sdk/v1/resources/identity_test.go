// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: the stored role forms codegen accepts; no target showed this.
func TestSplitIdentityRole(t *testing.T) {
	cases := []struct {
		in, role, value string
	}{
		{"id", "id", ""},
		{"status=ACTIVE", "status", "ACTIVE"},
		// Only the first `=` splits: an active value may itself hold one.
		{"status=a=b", "status", "a=b"},
		{"", "", ""},
	}
	for _, c := range cases {
		role, value := SplitIdentityRole(c.in)
		assert.Equal(t, c.role, role, c.in)
		assert.Equal(t, c.value, value, c.in)
	}
}
