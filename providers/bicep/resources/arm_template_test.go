// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/bicep/connection"
)

// generatorTemplate connects to one template of testdata/generator and
// returns it as a bicep.template.
//
// Measured: types.json and plain.json are the output of Bicep CLI 0.46.1
// (`bicep build types.bicep --stdout`, `bicep build plain.bicep --stdout`),
// 2026-12-10, checked in unchanged next to their sources.
func generatorTemplate(t *testing.T, name string) *mqlBicepTemplate {
	t.Helper()
	path := filepath.Join("testdata", "generator", name)
	asset := &inventory.Asset{
		Connections: []*inventory.Config{
			{Type: "bicep", Options: map[string]string{"path": path}},
		},
	}
	conn, err := connection.NewBicepConnection(0, asset, asset.Connections[0])
	require.NoError(t, err)
	runtime := &plugin.Runtime{
		Connection: conn,
		Resources:  &mapResources{m: map[string]plugin.Resource{}},
	}
	tmpl, err := newMqlBicepTemplate(runtime, conn.ARMTemplatePath(), conn.ARMTemplate())
	require.NoError(t, err)
	return tmpl
}

func TestARMTemplateCompiledWithTypesAndFunctions(t *testing.T) {
	// Measured: Bicep CLI 0.46.1, 2026-12-10.
	tmpl := generatorTemplate(t, "types.json")

	lv, err := tmpl.languageVersion()
	require.NoError(t, err)
	assert.Equal(t, "2.0", lv)

	gen, err := tmpl.generator()
	require.NoError(t, err)
	require.NotNil(t, gen)
	assert.Equal(t, "bicep", gen.Name.Data)
	assert.Equal(t, "0.46.1.21595", gen.Version.Data)
	assert.Equal(t, "16118542077212200527", gen.TemplateHash.Data)

	defs, err := tmpl.definitionNames()
	require.NoError(t, err)
	assert.Equal(t, []any{"skuName", "storageConfig"}, defs)

	ns, err := tmpl.functionNamespaces()
	require.NoError(t, err)
	assert.Equal(t, []any{"__bicep"}, ns)
}

func TestARMTemplateCompiledWithoutTypes(t *testing.T) {
	// Measured: Bicep CLI 0.46.1, 2026-12-10. A source with no types,
	// functions or extensions compiles without languageVersion, definitions
	// or functions, but still carries the generator block.
	tmpl := generatorTemplate(t, "plain.json")

	lv, err := tmpl.languageVersion()
	require.NoError(t, err)
	assert.Empty(t, lv)

	gen, err := tmpl.generator()
	require.NoError(t, err)
	require.NotNil(t, gen)
	assert.Equal(t, "0.46.1.21595", gen.Version.Data)
	assert.Equal(t, "16248431978907448284", gen.TemplateHash.Data)

	defs, err := tmpl.definitionNames()
	require.NoError(t, err)
	assert.Empty(t, defs)

	ns, err := tmpl.functionNamespaces()
	require.NoError(t, err)
	assert.Empty(t, ns)
}

func TestARMTemplateWithoutGeneratorIsNull(t *testing.T) {
	// Synthetic: a hand-written template (testdata/armtemplate) has no
	// metadata._generator block.
	runtime := armTemplateRuntime(t)
	tmpl := armTemplate(t, runtime)

	gen, err := tmpl.generator()
	require.NoError(t, err)
	assert.Nil(t, gen)
	assert.True(t, tmpl.Generator.State&plugin.StateIsNull != 0, "generator must be marked null")
}

func TestARMTemplateGenerator(t *testing.T) {
	cases := []struct {
		name     string
		metadata string
		want     *armGenerator
	}{
		// Synthetic: absent metadata.
		{name: "no metadata", metadata: ``, want: nil},
		// Synthetic: metadata without a generator, as a hand-written template has.
		{name: "no generator", metadata: `{"description":"x"}`, want: nil},
		// Synthetic: a generator that is not an object.
		{name: "generator not an object", metadata: `{"_generator":"bicep"}`, want: nil},
		// Synthetic: metadata that is not an object.
		{name: "metadata not an object", metadata: `[1]`, want: nil},
		// Synthetic: partial generator block.
		{name: "partial generator", metadata: `{"_generator":{"name":"bicep"}}`, want: &armGenerator{Name: "bicep"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, armTemplateGenerator(json.RawMessage(tc.metadata)))
		})
	}
}

func TestARMFunctionNamespaces(t *testing.T) {
	cases := []struct {
		name      string
		functions string
		want      []string
	}{
		// Synthetic: absent functions.
		{name: "absent", functions: ``, want: nil},
		// Synthetic: a hand-written template with two namespaces, kept in
		// template order.
		{
			name:      "two namespaces",
			functions: `[{"namespace":"contoso","members":{}},{"namespace":"fabrikam","members":{}}]`,
			want:      []string{"contoso", "fabrikam"},
		},
		// Synthetic: an entry without a namespace is skipped.
		{name: "missing namespace", functions: `[{"members":{}},{"namespace":"contoso"}]`, want: []string{"contoso"}},
		// Synthetic: functions that is not an array.
		{name: "not an array", functions: `{"namespace":"contoso"}`, want: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, armFunctionNamespaces(json.RawMessage(tc.functions)))
		})
	}
}

func TestARMSecureParameterTypeIsCaseInsensitive(t *testing.T) {
	// Synthetic: ARM type names in the casings templates use; no target showed this.
	runtime := armFixtureRuntime(t, map[string]string{"azuredeploy.json": `{
  ` + armHeader + `
  "parameters": {
    "a": { "type": "secureString" },
    "b": { "type": "SecureObject" },
    "c": { "type": "securestring" },
    "d": { "type": "secureobject" },
    "e": { "type": "string" }
  },
  "resources": []
}`})
	params, err := firstTemplate(t, runtime).parameters()
	require.NoError(t, err)
	secure := map[string]bool{}
	for _, p := range params {
		mp := p.(*mqlBicepTemplateParameter)
		secure[mp.Name.Data] = mp.Secure.Data
	}
	assert.Equal(t, map[string]bool{"a": true, "b": true, "c": true, "d": true, "e": false}, secure)
}

func TestARMResourceExistingAndExpressionTags(t *testing.T) {
	// Synthetic: a languageVersion 2.0 existing reference and expression tags;
	// no target showed this.
	runtime := armFixtureRuntime(t, map[string]string{"azuredeploy.json": `{
  ` + armHeader + `
  "languageVersion": "2.0",
  "resources": {
    "ref": {
      "type": "Microsoft.Storage/storageAccounts",
      "apiVersion": "2023-01-01",
      "name": "stexisting",
      "existing": true
    },
    "deployed": {
      "type": "Microsoft.Storage/storageAccounts",
      "apiVersion": "2023-01-01",
      "name": "stnew",
      "tags": "[parameters('tags')]"
    }
  }
}`})
	byName := map[string]*mqlBicepTemplateResource{}
	for _, r := range templateResources(t, runtime) {
		byName[r.Name.Data] = r
	}
	require.Len(t, byName, 2)
	assert.True(t, byName["stexisting"].Existing.Data)
	assert.False(t, byName["stnew"].Existing.Data)
	assert.Nil(t, byName["stnew"].Tags.Data, "expression tags are unknown, not empty")
	assert.Equal(t, map[string]any{}, byName["stexisting"].Tags.Data)
}

func TestARMMalformedEntriesAreErrors(t *testing.T) {
	// Synthetic: entries ARM itself rejects; no target showed this.
	runtime := armFixtureRuntime(t, map[string]string{"azuredeploy.json": `{
  ` + armHeader + `
  "parameters": { "p": "not an object" },
  "outputs": { "o": 5 },
  "resources": [
    { "type": "Microsoft.Storage/storageAccounts", "apiVersion": "2023-01-01", "name": "ok",
      "resources": [ "not an object" ] },
    "not an object"
  ]
}`})
	tmpl := firstTemplate(t, runtime)
	_, err := tmpl.parameters()
	assert.True(t, errors.Is(err, llx.ErrMalformedData), "parameters: %v", err)
	_, err = tmpl.outputs()
	assert.True(t, errors.Is(err, llx.ErrMalformedData), "outputs: %v", err)
	_, err = tmpl.resources()
	assert.True(t, errors.Is(err, llx.ErrMalformedData), "resources: %v", err)

	obj := map[string]any{
		"type": "Microsoft.Storage/storageAccounts", "name": "ok",
		"resources": []any{"not an object"},
	}
	r, err := newMqlBicepTemplateResource(runtime, "azuredeploy.json", "0", obj, "")
	require.NoError(t, err)
	_, err = r.resources()
	assert.True(t, errors.Is(err, llx.ErrMalformedData), "nested resources: %v", err)
}
