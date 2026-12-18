// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTfplan(t *testing.T) {
	data, err := os.ReadFile("./testdata/gcp/plan_simple.json")
	require.NoError(t, err)

	var plan Plan
	err = json.Unmarshal(data, &plan)
	require.NoError(t, err)
	assert.NotNil(t, plan)
}

func TestTfWithDynamicBlocksAndVariables(t *testing.T) {
	data, err := os.ReadFile("./testdata/dynamic_block/tfplan.json")
	require.NoError(t, err)

	var plan Plan
	err = json.Unmarshal(data, &plan)
	require.NoError(t, err)
	assert.NotNil(t, plan)
	_, ok := plan.Variables["environment"] // this exist in the testdata
	assert.True(t, ok)
	require.NotNil(t, plan.Applyable)
	assert.True(t, *plan.Applyable)
	require.NotNil(t, plan.Errored)
	assert.False(t, *plan.Errored)
}

func TestPlanConnectionDialect(t *testing.T) {
	// Measured: `tofu show -json tfplan` (OpenTofu 1.13.11) and
	// `terraform show -json tfplan` (Terraform 1.17.3) of the same
	// configuration, 2026-12-10.
	tests := []struct {
		file   string
		option string
		want   Dialect
	}{
		{"testdata/dialect/tofu-plan.json", "", DialectOpenTofu},
		{"testdata/dialect/terraform-plan.json", "", DialectTerraform},
		// A chosen connector is kept over the content.
		{"testdata/dialect/tofu-plan.json", "terraform", DialectTerraform},
		{"testdata/dialect/terraform-plan.json", "opentofu", DialectOpenTofu},
	}
	for _, tc := range tests {
		t.Run(tc.file+",option="+tc.option, func(t *testing.T) {
			assert.Equal(t, tc.want, documentConnectionDialect(t, NewPlanConnection, tc.file, tc.option))
		})
	}

	// Synthetic: each of the three places a plan names a provider, alone.
	for name, doc := range map[string]string{
		"resource_changes": `{"format_version":"1.2","resource_changes":[{"address":"a.b","provider_name":"registry.opentofu.org/hashicorp/null"}]}`,
		"planned_values": `{"format_version":"1.2","planned_values":{"root_module":{"child_modules":[{"address":"module.m",
			"resources":[{"address":"module.m.a.b","provider_name":"registry.opentofu.org/hashicorp/null"}]}]}}}`,
		"provider_config": `{"format_version":"1.2","configuration":{"provider_config":{"null":{"name":"null","full_name":"registry.opentofu.org/hashicorp/null"}}}}`,
	} {
		t.Run("only "+name, func(t *testing.T) {
			dir := writeFiles(t, map[string]string{"plan.json": doc})
			assert.Equal(t, DialectOpenTofu, documentConnectionDialect(t, NewPlanConnection, filepath.Join(dir, "plan.json"), ""))
		})
	}

	// Measured: plans holding only terraform_data name the built-in provider in
	// both tools (OpenTofu 1.13.11, Terraform 1.17.3, 2026-12-10), so the
	// default applies. The document is trimmed to that field.
	t.Run("built-in providers only", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"plan.json": `{"format_version":"1.2","terraform_version":"1.13.11",
			"resource_changes":[{"address":"terraform_data.a","provider_name":"terraform.io/builtin/terraform"}]}`})
		assert.Equal(t, DialectTerraform, documentConnectionDialect(t, NewPlanConnection, filepath.Join(dir, "plan.json"), ""))
	})
}
