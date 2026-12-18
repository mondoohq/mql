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
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func TestTfstate(t *testing.T) {
	data, err := os.ReadFile("./testdata/aws/state_simple.json")
	require.NoError(t, err)

	var state State
	err = json.Unmarshal(data, &state)
	require.NoError(t, err)
	assert.NotNil(t, state)
}

func TestStateConnectionDialect(t *testing.T) {
	// Measured: `tofu show -json` (OpenTofu 1.13.11) and `terraform show -json`
	// (Terraform 1.17.3) of the same applied configuration, 2026-12-10. Both
	// record a terraform_version, and the numbers overlap, so only the provider
	// registry tells them apart.
	tests := []struct {
		file   string
		option string
		want   Dialect
	}{
		{"testdata/dialect/tofu-state.json", "", DialectOpenTofu},
		{"testdata/dialect/terraform-state.json", "", DialectTerraform},
		{"testdata/dialect/tofu-state.json", "opentofu", DialectOpenTofu},
		// A chosen connector is kept over the content.
		{"testdata/dialect/tofu-state.json", "terraform", DialectTerraform},
		{"testdata/dialect/terraform-state.json", "tofu", DialectOpenTofu},
	}
	for _, tc := range tests {
		t.Run(tc.file+",option="+tc.option, func(t *testing.T) {
			assert.Equal(t, tc.want, documentConnectionDialect(t, NewStateConnection, tc.file, tc.option))
		})
	}

	// Synthetic: no provider names a registry, so the default applies.
	t.Run("built-in providers only", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"state.json": `{"format_version":"1.0","terraform_version":"1.13.11","values":{"root_module":{
			"resources":[{"address":"terraform_data.b","provider_name":"terraform.io/builtin/terraform"}]}}}`})
		assert.Equal(t, DialectTerraform, documentConnectionDialect(t, NewStateConnection, filepath.Join(dir, "state.json"), ""))
	})

	// Synthetic: the provider address sits in a child module only.
	t.Run("child module", func(t *testing.T) {
		dir := writeFiles(t, map[string]string{"state.json": `{"format_version":"1.0","values":{"root_module":{
			"child_modules":[{"address":"module.a","child_modules":[{"address":"module.a.module.b",
			"resources":[{"address":"module.a.module.b.null_resource.x","provider_name":"registry.opentofu.org/hashicorp/null"}]}]}]}}}`})
		assert.Equal(t, DialectOpenTofu, documentConnectionDialect(t, NewStateConnection, filepath.Join(dir, "state.json"), ""))
	})
}

// documentConnectionDialect opens a plan or state file with the given iac-tool
// option and returns the connection's dialect.
func documentConnectionDialect(t *testing.T, open func(uint32, *inventory.Asset) (*Connection, error), path, option string) Dialect {
	t.Helper()
	opts := map[string]string{"path": path}
	if option != "" {
		opts[OptionDialect] = option
	}
	conn, err := open(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: opts}},
	})
	require.NoError(t, err)
	return conn.Dialect()
}

func newStateConnectionFromJSON(t *testing.T, doc string) (*Connection, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "state.json")
	require.NoError(t, os.WriteFile(path, []byte(doc), 0o600))
	return NewStateConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Type: "state", Options: map[string]string{"path": path}}},
	})
}

// Synthetic: null entries in a state document; no target showed this. Each
// one used to panic the first reader of the state.
func TestStateConnectionDropsNullEntries(t *testing.T) {
	conn, err := newStateConnectionFromJSON(t, `{"format_version":"1.0","values":{
  "outputs": {"x": null, "y": {"value": 1}},
  "root_module": {"resources": [null, {"address": "a.b"}], "child_modules": [null, {"address": "module.m", "resources": [null], "child_modules": [null]}]}
}}`)
	require.NoError(t, err)
	state, err := conn.State()
	require.NoError(t, err)
	assert.Equal(t, []string{"y"}, keysOf(state.Values.Outputs))
	root := state.Values.RootModule
	require.Len(t, root.Resources, 1)
	require.Len(t, root.ChildModules, 1)
	assert.Empty(t, root.ChildModules[0].Resources)
	assert.Empty(t, root.ChildModules[0].ChildModules)
	require.NotPanics(t, func() { root.WalkChildModules(func(*Module) {}) })
}

// Synthetic: a state and a plan whose values have the wrong JSON type; no
// target showed this. The documents parse as JSON, so the decode error is
// malformed data.
func TestDocumentWithWrongShapeIsMalformedData(t *testing.T) {
	_, err := newStateConnectionFromJSON(t, `{"format_version":"1.0","values":{"root_module":{"resources":"nope"}}}`)
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))

	path := filepath.Join(t.TempDir(), "plan.json")
	require.NoError(t, os.WriteFile(path, []byte(`{"format_version":"1.0","resource_changes":{"a":1}}`), 0o600))
	_, err = NewPlanConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Type: "plan", Options: map[string]string{"path": path}}},
	})
	require.Error(t, err)
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
}
