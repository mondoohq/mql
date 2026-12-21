// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: malformed and edge-case entries; no target showed these.
func TestParseFunctionsAccessKeys(t *testing.T) {
	assert.Nil(t, ParseFunctionsAccessKeys(""))
	assert.Nil(t, ParseFunctionsAccessKeys("missing-secret,:no-id"), "no usable entry is no keys")

	// The secret is split off at the first colon and may contain slashes.
	got := ParseFunctionsAccessKeys(" dof_v1_a:/1x2y/3z , dof_v1_b:s:with:colons,missing-secret,:no-id,dof_v1_c: ")
	assert.Equal(t, map[string]string{
		"dof_v1_a": "/1x2y/3z",
		"dof_v1_b": "s:with:colons",
	}, got)
}
