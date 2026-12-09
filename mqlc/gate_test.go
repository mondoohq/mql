// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlc_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/mqlc"
)

// The test schema has the core and os providers, and no terraform provider.
// So a part that reads terraform stands for a provider that is not installed.
func TestCompileGate(t *testing.T) {
	tests := []struct {
		name string
		// Synthetic: each case is a filter shape; no target was scanned.
		src  string
		gate string
	}{
		{
			name: "the side of && that compiles",
			src:  `asset.platform == "terraform-hcl" && terraform.resources.length > 0`,
			gate: `asset.platform == "terraform-hcl"`,
		},
		{
			name: "the statements that compile",
			src:  "asset.family.contains(\"linux\")\nasset.kind != \"container-image\"\nterraform.resources.length > 0",
			gate: "asset.family.contains(\"linux\")\nasset.kind != \"container-image\"",
		},
		{
			name: "the leading parts only",
			src:  "asset.platform == \"terraform-hcl\"\nterraform.resources.length > 0\nasset.kind != \"container-image\"",
			gate: `asset.platform == "terraform-hcl"`,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			gate := mqlc.CompileGate(tc.src, nil, conf)
			require.NotNil(t, gate)
			assert.Equal(t, tc.gate, gate.Source)

			want, err := mqlc.Compile(tc.gate, nil, conf)
			require.NoError(t, err)
			assert.Equal(t, want.CodeV2.Id, gate.CodeV2.Id)
		})
	}
}

func TestCompileGate_None(t *testing.T) {
	tests := []struct {
		name string
		// Synthetic: each case is a filter shape; no target was scanned.
		src string
	}{
		{name: "one part", src: `asset.platform == "macos"`},
		{name: "the first part does not compile", src: `terraform.resources.length > 0 && asset.platform == "terraform-hcl"`},
		{name: "a top-level || makes one part", src: `asset.platform == "terraform-hcl" && terraform.resources.length > 0 || asset.platform == "macos"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assert.Nil(t, mqlc.CompileGate(tc.src, nil, conf))
		})
	}
}
