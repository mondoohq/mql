// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// TestLoadHclBlocks scans this package's testdata as a whole, so these
// fixtures live in the provider package's testdata.
const rootModulesTestdata = "../provider/testdata/root-modules"

// planReference is the part of a `show -json` plan that names addresses.
type planReference struct {
	Configuration struct {
		RootModule planModule `json:"root_module"`
	} `json:"configuration"`
	ResourceChanges []struct {
		Address string `json:"address"`
	} `json:"resource_changes"`
}

type planModule struct {
	Resources []struct {
		Address string `json:"address"`
	} `json:"resources"`
	ModuleCalls map[string]struct {
		Module planModule `json:"module"`
	} `json:"module_calls"`
}

func (m planModule) addresses(prefix string, out map[string]struct{}) {
	for _, r := range m.Resources {
		out[prefix+r.Address] = struct{}{}
	}
	for name, call := range m.ModuleCalls {
		call.Module.addresses(prefix+"module."+name+".", out)
	}
}

// readPlanAddresses returns the addresses of every resource and data block
// the plan's configuration lists, and the addresses of its resource changes
// with the instance keys stripped.
func readPlanAddresses(t *testing.T, tool, name string) (configured, changed []string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(rootModulesTestdata, "plans", tool, name+".json"))
	require.NoError(t, err)
	var plan planReference
	require.NoError(t, json.Unmarshal(raw, &plan))
	set := map[string]struct{}{}
	plan.Configuration.RootModule.addresses("", set)
	for a := range set {
		configured = append(configured, a)
	}
	for _, rc := range plan.ResourceChanges {
		changed = append(changed, StripInstanceKeys(rc.Address))
	}
	slices.Sort(configured)
	return configured, changed
}

func newRootModulesConnection(t *testing.T, path string, dialect Dialect) *Connection {
	t.Helper()
	asset := hclAsset(path)
	if dialect != "" {
		asset.Connections[0].Options[OptionDialect] = string(dialect)
	}
	conn, err := NewHclConnection(0, asset)
	require.NoError(t, err)
	return conn
}

func rootByDir(t *testing.T, conn *Connection, rel string) *RootModule {
	t.Helper()
	want := filepath.Join(conn.RootDir(), rel)
	for _, r := range conn.RootModules() {
		if r.Dir == want {
			return r
		}
	}
	require.Failf(t, "root module not found", "no root module %s", rel)
	return nil
}

func rootDirs(conn *Connection) []string {
	var res []string
	for _, r := range conn.RootModules() {
		rel, _ := filepath.Rel(conn.RootDir(), r.Dir)
		res = append(res, filepath.ToSlash(rel))
	}
	return res
}

func blockAddresses(r *RootModule) []string {
	var res []string
	for _, b := range r.Blocks {
		res = append(res, b.Address)
	}
	slices.Sort(res)
	return res
}

// callAddresses returns the addresses of the module calls of a root module,
// to any depth, such as module.a and module.a.module.b.
func callAddresses(r *RootModule) []string {
	var res []string
	var walk func([]*ModuleCall)
	walk = func(calls []*ModuleCall) {
		for _, call := range calls {
			res = append(res, "module."+strings.Join(call.Path, ".module."))
			walk(call.Calls)
		}
	}
	walk(r.Calls)
	return res
}

func withoutPrefix(addresses []string, prefix string) []string {
	return slices.DeleteFunc(slices.Clone(addresses), func(a string) bool {
		return strings.HasPrefix(a, prefix)
	})
}

// The addresses computed from the configuration are the addresses Terraform
// and OpenTofu list for it in a plan.
//
// Measured: init, plan -out, show -json on the configurations under
// testdata/root-modules, Terraform v1.17.3 and OpenTofu v1.13.14, 2026-12-29
// (testdata/root-modules/README.md).
func TestRootModules_AddressesMatchPlan(t *testing.T) {
	type root struct {
		dir  string
		plan string
		// notRead is the address prefix of a module call whose module the
		// scan does not read, because it is outside the scanned directory or
		// not part of the repository (a registry module, installed or not).
		// The plan lists its blocks; the root module lists only the call.
		notRead string
	}
	tests := []struct {
		name  string
		scan  string
		tools []string
		roots []root
	}{
		{
			name: "one root", scan: "one-root", tools: []string{"terraform", "tofu"},
			roots: []root{{dir: ".", plan: "one-root"}},
		},
		{
			name: "two roots sharing one module", scan: "two-roots", tools: []string{"terraform", "tofu"},
			roots: []root{
				{dir: "live/prod", plan: "two-roots_live_prod"},
				{dir: "live/staging", plan: "two-roots_live_staging"},
			},
		},
		{
			name: "one root of two scanned alone, its module outside the scan", scan: "two-roots/live/prod", tools: []string{"terraform", "tofu"},
			roots: []root{{dir: ".", plan: "two-roots_live_prod", notRead: "module.app."}},
		},
		{
			name: "nested module", scan: "nested", tools: []string{"terraform", "tofu"},
			roots: []root{{dir: ".", plan: "nested"}},
		},
		{
			name: "count and for_each", scan: "count", tools: []string{"terraform", "tofu"},
			roots: []root{{dir: ".", plan: "count"}},
		},
		{
			name: "registry module without modules.json", scan: "registry", tools: []string{"terraform", "tofu"},
			roots: []root{{dir: ".", plan: "registry", notRead: "module.registry."}},
		},
		{
			name: "registry module installed by terraform init", scan: "registry-init-terraform", tools: []string{"terraform"},
			roots: []root{{dir: ".", plan: "registry", notRead: "module.registry."}},
		},
		{
			name: "registry module installed by tofu init", scan: "registry-init-tofu", tools: []string{"tofu"},
			roots: []root{{dir: ".", plan: "registry", notRead: "module.registry."}},
		},
		{
			// The default rule misses live/staging, which tests/smoke calls,
			// and takes tests/smoke and the uncalled modules/vpc as roots.
			// Terraform plans all four directories.
			name: "roots found by default where the override matters", scan: "pinned-roots", tools: []string{"terraform", "tofu"},
			roots: []root{
				{dir: "live/prod", plan: "pinned-roots_live_prod"},
				{dir: "modules/vpc", plan: "pinned-roots_modules_vpc"},
				{dir: "tests/smoke", plan: "pinned-roots_tests_smoke"},
			},
		},
		{
			name: "module repository", scan: "module-repo", tools: []string{"terraform", "tofu"},
			roots: []root{
				{dir: "examples/basic", plan: "module-repo_examples_basic"},
				{dir: "modules/unused", plan: "module-repo_modules_unused"},
			},
		},
	}
	dialects := map[string]Dialect{"terraform": DialectTerraform, "tofu": DialectOpenTofu}
	for _, tc := range tests {
		for _, tool := range tc.tools {
			t.Run(tc.name+"/"+tool, func(t *testing.T) {
				conn := newRootModulesConnection(t, filepath.Join(rootModulesTestdata, tc.scan), dialects[tool])
				var wantDirs []string
				for _, r := range tc.roots {
					wantDirs = append(wantDirs, r.dir)
				}
				require.Equal(t, wantDirs, rootDirs(conn))

				for _, r := range tc.roots {
					configured, changed := readPlanAddresses(t, tool, r.plan)
					want := configured
					if r.notRead != "" {
						want = withoutPrefix(configured, r.notRead)
						require.NotEqual(t, configured, want, "the plan lists blocks of the module that is not read")
					}
					rm := rootByDir(t, conn, r.dir)
					got := blockAddresses(rm)
					assert.Equal(t, want, got, "root %s", r.dir)
					// A plan address the root module does not list lies below
					// one of its module calls.
					calls := callAddresses(rm)
					for _, a := range configured {
						if slices.Contains(got, a) {
							continue
						}
						assert.True(t, slices.ContainsFunc(calls, func(c string) bool {
							return strings.HasPrefix(a, c+".")
						}), "root %s: %s is below none of the module calls %v", r.dir, a, calls)
					}
					// Every change of the plan is an instance of a configured
					// block. The changes are not the full list: a data source
					// read while planning and a module with count = 0 have none.
					for _, a := range changed {
						assert.Contains(t, configured, a, "root %s", r.dir)
					}
				}
			})
		}
	}
}

// A block of a module two roots call appears under both roots, under the
// address each root gives it.
func TestRootModules_SharedModule(t *testing.T) {
	conn := newRootModulesConnection(t, filepath.Join(rootModulesTestdata, "two-roots"), DialectTerraform)
	module := filepath.Join(conn.RootDir(), "modules", "app", "main.tf")

	addressesOf := func(root string) []string {
		var res []string
		for _, b := range rootByDir(t, conn, root).Blocks {
			if b.Block.DefRange.Filename == module && b.Block.Labels[0] == "terraform_data" {
				res = append(res, b.Address)
			}
		}
		return res
	}
	assert.Equal(t, []string{"module.app.terraform_data.app"}, addressesOf("live/prod"))
	assert.Equal(t, []string{"module.web.terraform_data.app"}, addressesOf("live/staging"))
}

func findCall(calls []*ModuleCall, path ...string) *ModuleCall {
	for _, c := range calls {
		if slices.Equal(c.Path, path) {
			return c
		}
		if found := findCall(c.Calls, path...); found != nil {
			return found
		}
	}
	return nil
}

func TestRootModules_ModuleCalls(t *testing.T) {
	t.Run("local sources resolve without modules.json, to any depth", func(t *testing.T) {
		conn := newRootModulesConnection(t, filepath.Join(rootModulesTestdata, "nested"), DialectTerraform)
		root := rootByDir(t, conn, ".")
		b := findCall(root.Calls, "a", "b")
		require.NotNil(t, b)
		assert.Equal(t, ModuleCallLocal, b.Resolution)
		assert.Equal(t, "../b", b.Source)
		assert.Equal(t, filepath.Join(conn.RootDir(), "modules", "b"), b.Dir)
		assert.Equal(t, filepath.Join(conn.RootDir(), "modules", "a"), b.CallerDir)
	})

	t.Run("a registry source without modules.json is not resolved", func(t *testing.T) {
		conn := newRootModulesConnection(t, filepath.Join(rootModulesTestdata, "registry"), DialectTerraform)
		call := findCall(rootByDir(t, conn, ".").Calls, "registry")
		require.NotNil(t, call)
		assert.Equal(t, ModuleCallNotInstalled, call.Resolution)
		assert.Equal(t, "vancluever/module/null", call.Source)
		assert.Equal(t, "2.0.2", call.Version)
		assert.Empty(t, call.Dir)
		assert.Empty(t, call.Calls)
	})

	for _, scan := range []string{"registry-init-terraform", "registry-init-tofu"} {
		t.Run("a registry source resolves through modules.json: "+scan, func(t *testing.T) {
			conn := newRootModulesConnection(t, filepath.Join(rootModulesTestdata, scan), "")
			call := findCall(rootByDir(t, conn, ".").Calls, "registry")
			require.NotNil(t, call)
			assert.Equal(t, ModuleCallInstalled, call.Resolution)
			assert.Equal(t, filepath.Join(conn.RootDir(), ".terraform", "modules", "registry"), call.Dir)
			require.NotNil(t, call.Record)
			assert.True(t, strings.HasSuffix(call.Record.SourceAddr, "/vancluever/module/null"), call.Record.SourceAddr)
		})
	}

	// The fixtures keep the module init installed, with its examples/basic.
	// Like the rest of the scan, the root module walk does not read them: one
	// root module, its installed call with no calls below it, and only the
	// root's own block.
	for _, scan := range []string{"registry-init-terraform", "registry-init-tofu"} {
		t.Run("an installed module is not read: "+scan, func(t *testing.T) {
			conn := newRootModulesConnection(t, filepath.Join(rootModulesTestdata, scan), "")
			require.Equal(t, []string{"."}, rootDirs(conn))
			root := rootByDir(t, conn, ".")
			call := findCall(root.Calls, "registry")
			require.NotNil(t, call)
			assert.Equal(t, ModuleCallInstalled, call.Resolution)
			assert.Empty(t, call.Calls)
			assert.Equal(t, []string{"null_resource.local"}, blockAddresses(root))
			for path := range conn.Parser().Files() {
				assert.NotContains(t, filepath.ToSlash(path), ".terraform/")
			}
		})
	}

	t.Run("a local source outside the scanned directory is not read", func(t *testing.T) {
		conn := newRootModulesConnection(t, filepath.Join(rootModulesTestdata, "two-roots", "live", "prod"), DialectTerraform)
		call := findCall(rootByDir(t, conn, ".").Calls, "app")
		require.NotNil(t, call)
		assert.Equal(t, ModuleCallOutsideScan, call.Resolution)
		assert.Empty(t, call.Dir)
	})

	t.Run("count and for_each mark a call repeated", func(t *testing.T) {
		conn := newRootModulesConnection(t, filepath.Join(rootModulesTestdata, "count"), DialectTerraform)
		calls := rootByDir(t, conn, ".").Calls
		for _, name := range []string{"counted", "keyed", "none"} {
			call := findCall(calls, name)
			require.NotNil(t, call, name)
			assert.True(t, call.Repeated, name)
		}
		conn = newRootModulesConnection(t, filepath.Join(rootModulesTestdata, "nested"), DialectTerraform)
		assert.False(t, findCall(rootByDir(t, conn, ".").Calls, "a").Repeated)
	})

	t.Run("a source that is not a plain string is not resolved", func(t *testing.T) {
		// Synthetic: OpenTofu evaluates a source from variables and locals; no
		// fixture here uses one.
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "main.tf"), "locals {\n  m = \"./m\"\n}\n\nmodule \"m\" {\n  source = local.m\n}\n")
		writeFile(t, filepath.Join(dir, "m", "main.tf"), "resource \"null_resource\" \"x\" {}\n")
		conn := newRootModulesConnection(t, dir, DialectOpenTofu)
		call := findCall(rootByDir(t, conn, ".").Calls, "m")
		require.NotNil(t, call)
		assert.Equal(t, ModuleCallUnknownSource, call.Resolution)
		// m is called by nothing the scan can read, so it counts as a root.
		assert.Equal(t, []string{".", "m"}, rootDirs(conn))
	})

	t.Run("a local source naming a directory without configuration", func(t *testing.T) {
		// Synthetic: a call to a directory that is not there.
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "main.tf"), "module \"gone\" {\n  source = \"./gone\"\n}\n")
		conn := newRootModulesConnection(t, dir, DialectTerraform)
		call := findCall(rootByDir(t, conn, ".").Calls, "gone")
		require.NotNil(t, call)
		assert.Equal(t, ModuleCallMissing, call.Resolution)
	})

	t.Run("modules that call each other in a circle end the walk", func(t *testing.T) {
		// Synthetic: Terraform rejects this configuration.
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "main.tf"), "module \"a\" {\n  source = \"./a\"\n}\n")
		writeFile(t, filepath.Join(dir, "a", "main.tf"), "module \"b\" {\n  source = \"../b\"\n}\nresource \"null_resource\" \"a\" {}\n")
		writeFile(t, filepath.Join(dir, "b", "main.tf"), "module \"a\" {\n  source = \"../a\"\n}\n")
		conn := newRootModulesConnection(t, dir, DialectTerraform)
		assert.Equal(t, []string{"."}, rootDirs(conn))
		assert.Equal(t, []string{"module.a.null_resource.a"}, blockAddresses(rootByDir(t, conn, ".")))
	})
}

// The root module rule and the cases it decides wrongly.
func TestIsRootModuleDir(t *testing.T) {
	assert.True(t, isRootModuleDir(moduleDirFacts{Dir: "live/prod"}), "nothing calls it")
	assert.False(t, isRootModuleDir(moduleDirFacts{Dir: "modules/app", Called: true}), "a root calls it")
	assert.True(t, isRootModuleDir(moduleDirFacts{Dir: "stack", Called: true, HasBackend: true}), "called, with a backend")

	t.Run("a module called by an example is not a root, an uncalled module is", func(t *testing.T) {
		// Measured: Terraform v1.17.3 plans each of the three directories of
		// module-repo as a root (plans/terraform/module-repo*.json). The rule
		// takes the repository's own module, which its example calls, as a
		// module, and the module nothing in the repository calls as a root.
		conn := newRootModulesConnection(t, filepath.Join(rootModulesTestdata, "module-repo"), DialectTerraform)
		assert.Equal(t, []string{"examples/basic", "modules/unused"}, rootDirs(conn))
	})

	// Synthetic: a stack that is applied on its own and also called, saying
	// where its state is stored with each of the three blocks that do.
	for name, block := range map[string]string{
		"backend":     "backend \"local\" {}",
		"cloud":       "cloud {\n    organization = \"example\"\n  }",
		"state_store": "state_store \"local\" {}",
	} {
		t.Run("a called directory with a "+name+" block is a root", func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, filepath.Join(dir, "main.tf"), "module \"stack\" {\n  source = \"./stack\"\n}\n")
			writeFile(t, filepath.Join(dir, "stack", "main.tf"), "terraform {\n  "+block+"\n}\nresource \"null_resource\" \"s\" {}\n")
			conn := newRootModulesConnection(t, dir, DialectTerraform)
			assert.Equal(t, []string{".", "stack"}, rootDirs(conn))
			assert.Equal(t, []string{"null_resource.s"}, blockAddresses(rootByDir(t, conn, "stack")))
			assert.Equal(t, []string{"module.stack.null_resource.s"}, blockAddresses(rootByDir(t, conn, ".")))
		})
	}

	t.Run("a called directory with only required_providers is not a root", func(t *testing.T) {
		// Synthetic: a terraform block that does not say where state is stored.
		dir := t.TempDir()
		writeFile(t, filepath.Join(dir, "main.tf"), "module \"stack\" {\n  source = \"./stack\"\n}\n")
		writeFile(t, filepath.Join(dir, "stack", "main.tf"), "terraform {\n  required_providers {}\n}\nresource \"null_resource\" \"s\" {}\n")
		conn := newRootModulesConnection(t, dir, DialectTerraform)
		assert.Equal(t, []string{"."}, rootDirs(conn))
	})

	t.Run("the scanned directory, called by nothing, is the only root", func(t *testing.T) {
		conn := newRootModulesConnection(t, filepath.Join(rootModulesTestdata, "one-root"), DialectTerraform)
		assert.Equal(t, []string{"."}, rootDirs(conn))
	})
}

func TestRootModules_PlanAndStateHaveNone(t *testing.T) {
	conn, err := NewPlanConnection(0, &inventory.Asset{Connections: []*inventory.Config{{
		Type:    "terraform-plan",
		Options: map[string]string{"path": filepath.Join(rootModulesTestdata, "plans", "terraform", "nested.json")},
	}}})
	require.NoError(t, err)
	assert.Nil(t, conn.RootModules())
}

func TestStripInstanceKeys(t *testing.T) {
	tests := []struct{ in, want string }{
		// Measured: resource_changes of plans/terraform/count.json.
		{`null_resource.counted[0]`, `null_resource.counted`},
		{`random_pet.each["alpha"]`, `random_pet.each`},
		{`module.counted[1].terraform_data.inner`, `module.counted.terraform_data.inner`},
		{`module.keyed["a.b"].terraform_data.inner`, `module.keyed.terraform_data.inner`},
		{`module.keyed["c]d"].terraform_data.inner`, `module.keyed.terraform_data.inner`},
		{`module.a.module.b.terraform_data.in_b`, `module.a.module.b.terraform_data.in_b`},
		// Synthetic: an escaped quote and a bracket inside a string key.
		{`module.m["x\"]["].data.null_data_source.d[2]`, `module.m.data.null_data_source.d`},
	}
	for _, tc := range tests {
		assert.Equal(t, tc.want, StripInstanceKeys(tc.in), tc.in)
	}
}

func newNamedRootsConnection(t *testing.T, path, roots string) (*Connection, error) {
	t.Helper()
	asset := hclAsset(path)
	asset.Connections[0].Options[OptionDialect] = string(DialectTerraform)
	asset.Connections[0].Options[OptionRootModules] = roots
	return NewHclConnection(0, asset)
}

// Root modules the user names replace the ones the rule finds.
func TestRootModules_Named(t *testing.T) {
	t.Run("naming the top of a module repository makes it a root", func(t *testing.T) {
		// Measured: plans/terraform/module-repo.json is Terraform v1.17.3's plan
		// of the top directory, which the rule does not take as a root.
		conn, err := newNamedRootsConnection(t, filepath.Join(rootModulesTestdata, "module-repo"), ".")
		require.NoError(t, err)
		assert.Equal(t, []string{"."}, rootDirs(conn))
		configured, _ := readPlanAddresses(t, "terraform", "module-repo")
		assert.Equal(t, configured, blockAddresses(rootByDir(t, conn, ".")))
	})

	t.Run("named roots replace the found ones and are not added to them", func(t *testing.T) {
		conn, err := newNamedRootsConnection(t, filepath.Join(rootModulesTestdata, "module-repo"), "examples/basic,.")
		require.NoError(t, err)
		assert.Equal(t, []string{".", "examples/basic"}, rootDirs(conn))

		conn, err = newNamedRootsConnection(t, filepath.Join(rootModulesTestdata, "two-roots"), "live/prod")
		require.NoError(t, err)
		assert.Equal(t, []string{"live/prod"}, rootDirs(conn))
		configured, _ := readPlanAddresses(t, "terraform", "two-roots_live_prod")
		assert.Equal(t, configured, blockAddresses(rootByDir(t, conn, "live/prod")))
	})

	t.Run("naming the real roots fixes both a missed root and extra ones", func(t *testing.T) {
		// Measured: plans/{terraform,tofu}/pinned-roots_live_*.json, Terraform
		// v1.17.3 and OpenTofu v1.13.14.
		scan := filepath.Join(rootModulesTestdata, "pinned-roots")
		conn := newRootModulesConnection(t, scan, DialectTerraform)
		assert.Equal(t, []string{"live/prod", "modules/vpc", "tests/smoke"}, rootDirs(conn))

		for _, tool := range []string{"terraform", "tofu"} {
			conn, err := newNamedRootsConnection(t, scan, "live/prod,live/staging")
			require.NoError(t, err)
			assert.Equal(t, []string{"live/prod", "live/staging"}, rootDirs(conn))
			for _, dir := range []string{"live/prod", "live/staging"} {
				configured, _ := readPlanAddresses(t, tool, "pinned-roots_"+strings.ReplaceAll(dir, "/", "_"))
				assert.Equal(t, configured, blockAddresses(rootByDir(t, conn, dir)), "%s %s", tool, dir)
			}
		}
	})

	t.Run("names are cleaned and duplicates dropped", func(t *testing.T) {
		conn, err := newNamedRootsConnection(t, filepath.Join(rootModulesTestdata, "two-roots"), " ./live/prod/ ,live/staging,live/prod,,live/./staging")
		require.NoError(t, err)
		assert.Equal(t, []string{"live/prod", "live/staging"}, rootDirs(conn))
	})

	errorCases := []struct {
		name, roots, message string
	}{
		{"a directory that does not exist", "live/missing", `root module "live/missing" holds no Terraform or OpenTofu configuration file`},
		{"a directory without configuration files", "modules", `root module "modules" holds no Terraform or OpenTofu configuration file`},
		{"a path that leaves the scanned directory", "../one-root", `root module "../one-root" is not inside the scanned directory`},
		{"an absolute path", "/live/prod", `root module "/live/prod" is not inside the scanned directory`},
		{"an option naming nothing", " , ", "option root-modules names no root module"},
	}
	for _, tc := range errorCases {
		t.Run("refused: "+tc.name, func(t *testing.T) {
			_, err := newNamedRootsConnection(t, filepath.Join(rootModulesTestdata, "two-roots"), tc.roots)
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.message)
		})
	}
}
