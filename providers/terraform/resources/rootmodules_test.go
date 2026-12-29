// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/terraform/connection"
	"go.mondoo.com/mql/utils/syncx"
)

// The configurations and their reference plans are described in
// provider/testdata/root-modules/README.md.
const rootModulesFixtures = "../provider/testdata/root-modules"

func terraformResource(t *testing.T, rt *plugin.Runtime) *mqlTerraform {
	t.Helper()
	o, err := CreateResource(rt, "terraform", map[string]*llx.RawData{})
	require.NoError(t, err)
	return o.(*mqlTerraform)
}

func rootModulesOf(t *testing.T, rt *plugin.Runtime) map[string]*mqlTerraformRootModule {
	t.Helper()
	roots := terraformResource(t, rt).GetRootModules()
	require.NoError(t, roots.Error)
	res := map[string]*mqlTerraformRootModule{}
	for _, r := range roots.Data {
		rm := r.(*mqlTerraformRootModule)
		res[rm.Dir.Data] = rm
	}
	return res
}

func appliedAddresses(t *testing.T, rm *mqlTerraformRootModule) map[string]*mqlTerraformRootModuleBlock {
	t.Helper()
	blocks := rm.GetBlocks()
	require.NoError(t, blocks.Error)
	res := map[string]*mqlTerraformRootModuleBlock{}
	for _, b := range blocks.Data {
		applied := b.(*mqlTerraformRootModuleBlock)
		res[applied.Address.Data] = applied
	}
	return res
}

func moduleCallsOf(t *testing.T, calls *plugin.TValue[[]any]) map[string]*mqlTerraformModuleCall {
	t.Helper()
	require.NoError(t, calls.Error)
	res := map[string]*mqlTerraformModuleCall{}
	for _, c := range calls.Data {
		call := c.(*mqlTerraformModuleCall)
		res[call.Address.Data] = call
	}
	return res
}

// Measured: the addresses below are the ones in plans/terraform/*.json, made
// with Terraform v1.17.3 on 2026-12-29.
func TestRootModules_TwoRootsShareOneModule(t *testing.T) {
	rt := newRuntimeForDir(t, filepath.Join(rootModulesFixtures, "two-roots"))
	roots := rootModulesOf(t, rt)
	require.Len(t, roots, 2)

	prod := appliedAddresses(t, roots["live/prod"])
	assert.ElementsMatch(t, []string{
		"null_resource.prod_only",
		"module.app.terraform_data.app",
		"module.app.data.null_data_source.settings",
	}, keys(prod))
	staging := appliedAddresses(t, roots["live/staging"])
	assert.ElementsMatch(t, []string{
		"module.web.terraform_data.app",
		"module.web.data.null_data_source.settings",
	}, keys(staging))

	// A block of the root module has no module call; a block of a module has
	// the call that brings it in, made by the same root module.
	assert.Nil(t, prod["null_resource.prod_only"].GetModuleCall().Data)
	call := prod["module.app.terraform_data.app"].GetModuleCall().Data
	require.NotNil(t, call)
	assert.Equal(t, "module.app", call.Address.Data)
	assert.Same(t, roots["live/prod"], call.RootModule.Data)

	// The shared block is one terraform.block with two applications.
	shared := prod["module.app.terraform_data.app"].Block.Data
	assert.Same(t, shared, staging["module.web.terraform_data.app"].Block.Data)
	apps := shared.GetApplications()
	require.NoError(t, apps.Error)
	got := map[string]string{}
	for _, a := range apps.Data {
		applied := a.(*mqlTerraformRootModuleBlock)
		got[applied.RootModule.Data.Dir.Data] = applied.Address.Data
	}
	assert.Equal(t, map[string]string{
		"live/prod":    "module.app.terraform_data.app",
		"live/staging": "module.web.terraform_data.app",
	}, got)

	rootsOfBlock := shared.GetRootModules()
	require.NoError(t, rootsOfBlock.Error)
	assert.Len(t, rootsOfBlock.Data, 2)

	// The module block itself applies nothing.
	moduleBlock := call.GetBlock()
	require.NoError(t, moduleBlock.Error)
	assert.Equal(t, "module", moduleBlock.Data.Type.Data)
	empty := moduleBlock.Data.GetApplications()
	require.NoError(t, empty.Error)
	assert.Empty(t, empty.Data)
}

func TestRootModules_NestedModuleCalls(t *testing.T) {
	rt := newRuntimeForDir(t, filepath.Join(rootModulesFixtures, "nested"))
	root := rootModulesOf(t, rt)["."]
	require.NotNil(t, root)

	calls := moduleCallsOf(t, root.GetModuleCalls())
	a := calls["module.a"]
	require.NotNil(t, a)
	assert.Equal(t, "local", a.Resolution.Data)
	assert.Equal(t, "modules/a", a.Dir.Data)
	assert.Equal(t, "./modules/a", a.Source.Data)
	assert.False(t, a.Repeated.Data)

	inner := moduleCallsOf(t, a.GetModuleCalls())
	b := inner["module.a.module.b"]
	require.NotNil(t, b)
	assert.Equal(t, "b", b.Name.Data)
	assert.Equal(t, "modules/b", b.Dir.Data)
	assert.Empty(t, moduleCallsOf(t, b.GetModuleCalls()))

	applied := appliedAddresses(t, root)
	assert.Same(t, b, applied["module.a.module.b.data.null_data_source.x"].GetModuleCall().Data)
}

func TestRootModules_RegistryModule(t *testing.T) {
	t.Run("without modules.json", func(t *testing.T) {
		rt := newRuntimeForDir(t, filepath.Join(rootModulesFixtures, "registry"))
		root := rootModulesOf(t, rt)["."]
		call := moduleCallsOf(t, root.GetModuleCalls())["module.registry"]
		require.NotNil(t, call)
		assert.Equal(t, "not-installed", call.Resolution.Data)
		assert.Equal(t, "vancluever/module/null", call.Source.Data)
		assert.Equal(t, "2.0.2", call.Version.Data)
		assert.Equal(t, "", call.Dir.Data)
		assert.Nil(t, call.GetModule().Data)
		assert.Equal(t, []string{"null_resource.local"}, keys(appliedAddresses(t, root)))
	})

	t.Run("installed by init", func(t *testing.T) {
		rt := newRuntimeForDir(t, filepath.Join(rootModulesFixtures, "registry-init-terraform"))
		root := rootModulesOf(t, rt)["."]
		call := moduleCallsOf(t, root.GetModuleCalls())["module.registry"]
		require.NotNil(t, call)
		assert.Equal(t, "installed", call.Resolution.Data)
		assert.Equal(t, ".terraform/modules/registry", call.Dir.Data)
		module := call.GetModule()
		require.NoError(t, module.Error)
		require.NotNil(t, module.Data)
		assert.Equal(t, "registry.terraform.io/vancluever/module/null", module.Data.Source.Data)

		applied := appliedAddresses(t, root)
		installed := applied["module.registry.null_resource.resource"]
		require.NotNil(t, installed)
		// The installed module's block has its source text, though its file
		// is not part of the scanned configuration.
		ctx := installed.Block.Data.GetContext()
		require.NoError(t, ctx.Error)
		assert.Contains(t, ctx.Data.Content.Data, `resource "null_resource" "resource"`)
		blocks := terraformResource(t, rt).GetBlocks()
		require.NoError(t, blocks.Error)
		for _, b := range blocks.Data {
			assert.NotEqual(t, installed.Block.Data.__id, b.(*mqlTerraformBlock).__id)
		}
	})
}

func TestRootModules_Settings(t *testing.T) {
	rt := newRuntimeForDir(t, filepath.Join(rootModulesFixtures, "one-root"))
	settings := rootModulesOf(t, rt)["."].GetSettings()
	require.NoError(t, settings.Error)
	backend := settings.Data.GetBackend()
	require.NoError(t, backend.Error)
	assert.Equal(t, "local", backend.Data.(map[string]any)["type"])
	assert.Equal(t, "state/terraform.tfstate", backend.Data.(map[string]any)["path"])
	providers := settings.Data.GetRequiredProviders()
	require.NoError(t, providers.Error)
	assert.Len(t, providers.Data, 2)

	// A root module without a terraform block has empty settings.
	rt = newRuntimeForDir(t, filepath.Join(rootModulesFixtures, "two-roots"))
	settings = rootModulesOf(t, rt)["live/prod"].GetSettings()
	require.NoError(t, settings.Error)
	assert.Nil(t, settings.Data.GetBlock().Data)
	assert.Empty(t, settings.Data.GetBackend().Data)
	assert.Empty(t, settings.Data.GetRequiredProviders().Data)
}

// Synthetic: two root modules call a module under the same name, so the
// calls and the applied blocks share an address and differ only by root.
func TestRootModules_SameAddressInTwoRoots(t *testing.T) {
	dir := t.TempDir()
	write := func(rel, content string) {
		path := filepath.Join(dir, rel)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	write("a/main.tf", "module \"m\" {\n  source = \"../m\"\n}\n")
	write("b/main.tf", "module \"m\" {\n  source = \"../m\"\n}\n")
	write("m/main.tf", "resource \"null_resource\" \"x\" {}\n")

	rt := newRuntimeForDir(t, dir)
	roots := rootModulesOf(t, rt)
	require.Len(t, roots, 2)
	callA := moduleCallsOf(t, roots["a"].GetModuleCalls())["module.m"]
	callB := moduleCallsOf(t, roots["b"].GetModuleCalls())["module.m"]
	require.NotNil(t, callA)
	require.NotNil(t, callB)
	assert.NotEqual(t, callA.__id, callB.__id)
	assert.Equal(t, "a", callA.RootModule.Data.Dir.Data)
	assert.Equal(t, "b", callB.RootModule.Data.Dir.Data)

	blockA := appliedAddresses(t, roots["a"])["module.m.null_resource.x"]
	blockB := appliedAddresses(t, roots["b"])["module.m.null_resource.x"]
	require.NotNil(t, blockA)
	require.NotNil(t, blockB)
	assert.NotEqual(t, blockA.__id, blockB.__id)
	apps := blockA.Block.Data.GetApplications()
	require.NoError(t, apps.Error)
	assert.Len(t, apps.Data, 2)
}

func TestRootModules_PlanHasNone(t *testing.T) {
	asset := &inventory.Asset{Connections: []*inventory.Config{{
		Type:    "terraform-plan",
		Options: map[string]string{"path": filepath.Join(rootModulesFixtures, "plans", "terraform", "nested.json")},
	}}}
	conn, err := connection.NewPlanConnection(1, asset)
	require.NoError(t, err)
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	roots := terraformResource(t, rt).GetRootModules()
	require.NoError(t, roots.Error)
	assert.Nil(t, roots.Data)
}

func keys[V any](m map[string]V) []string {
	res := make([]string, 0, len(m))
	for k := range m {
		res = append(res, k)
	}
	return res
}

// Root modules named with the root-modules option are the ones the resources
// list.
func TestRootModules_NamedRoots(t *testing.T) {
	asset := &inventory.Asset{Connections: []*inventory.Config{{
		Type: "hcl",
		Options: map[string]string{
			"path":                       filepath.Join(rootModulesFixtures, "module-repo"),
			connection.OptionRootModules: ".",
		},
	}}}
	conn, err := connection.NewHclConnection(1, asset)
	require.NoError(t, err)
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	roots := rootModulesOf(t, rt)
	require.Len(t, roots, 1)
	// Measured: plans/terraform/module-repo.json lists terraform_data.this.
	assert.Equal(t, []string{"terraform_data.this"}, keys(appliedAddresses(t, roots["."])))
	assert.Empty(t, moduleCallsOf(t, roots["."].GetModuleCalls()))
}

func newRuntimeWithOptions(t *testing.T, options map[string]string) *plugin.Runtime {
	conn, err := connection.NewHclConnection(1, &inventory.Asset{Connections: []*inventory.Config{{Type: "hcl", Options: options}}})
	require.NoError(t, err)
	return &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
}

// The default rule misses live/staging, which tests/smoke calls as a module,
// and takes tests/smoke and the uncalled modules/vpc as roots. Naming
// live/prod and live/staging lists exactly those.
func TestRootModules_NamedRootsReplaceDetected(t *testing.T) {
	scan := filepath.Join(rootModulesFixtures, "pinned-roots")

	detected := rootModulesOf(t, newRuntimeWithOptions(t, map[string]string{"path": scan}))
	assert.ElementsMatch(t, []string{"live/prod", "modules/vpc", "tests/smoke"}, keys(detected))

	named := rootModulesOf(t, newRuntimeWithOptions(t, map[string]string{
		"path":                       scan,
		connection.OptionRootModules: "live/prod,live/staging",
	}))
	assert.ElementsMatch(t, []string{"live/prod", "live/staging"}, keys(named))
	// Measured: plans/{terraform,tofu}/pinned-roots_live_*.json list
	// module.app.terraform_data.app for both roots.
	for _, dir := range []string{"live/prod", "live/staging"} {
		assert.Equal(t, []string{"module.app.terraform_data.app"}, keys(appliedAddresses(t, named[dir])), dir)
	}
}
