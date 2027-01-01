// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package provider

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
	"go.mondoo.com/mql/types"
)

// The fixtures in testdata/hcl-source/<tool> are the configuration of one
// repository: the root module live/prod, which calls modules/pet, and the
// states and the plan Terraform and OpenTofu wrote for it. See the README.
const fixtureRemote = "git@github.com:exampleorg/infra-repo.git"

var fixtureTools = []string{"terraform", "opentofu"}

// copyTree copies the regular files below src into dst.
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	require.NoError(t, filepath.WalkDir(src, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	}))
}

// fixtureCheckout is a git checkout of the fixture repository with origin
// fixtureRemote. Without a remote it is a plain directory.
func fixtureCheckout(t *testing.T, tool string, withGit bool) string {
	t.Helper()
	dir := t.TempDir()
	if withGit {
		initCheckout(t, dir, fixtureRemote)
	}
	copyTree(t, filepath.Join("testdata", "hcl-source", tool), dir)
	return dir
}

// gitHclPlatformID is the platform id of a repository a git integration
// discovered and the HCL git connection scanned, read from detect() itself.
func gitHclPlatformID(t *testing.T, sshURL string) string {
	t.Helper()
	asset := &inventory.Asset{Connections: []*inventory.Config{{
		Type:    HclGitConnectionType,
		Options: map[string]string{"ssh-url": sshURL},
	}}}
	require.NoError(t, (&Service{}).detect(asset, nil))
	require.Len(t, asset.PlatformIds, 1)
	return asset.PlatformIds[0]
}

// scannedRootModules connects an HCL scan of dir and returns its platform id
// and the ids of its terraform.rootModule resources, as the scan builds them.
func scannedRootModules(t *testing.T, dir string) (string, []string) {
	t.Helper()
	srv := &Service{Service: plugin.NewService()}
	res, err := srv.Connect(&plugin.ConnectReq{Asset: &inventory.Asset{Connections: []*inventory.Config{{
		Type:    HclConnectionType,
		Options: map[string]string{"path": dir},
	}}}}, nil)
	require.NoError(t, err)
	created, err := srv.GetData(&plugin.DataReq{Connection: res.Id, Resource: "terraform"})
	require.NoError(t, err)
	data, err := srv.GetData(&plugin.DataReq{Connection: res.Id, Resource: "terraform", ResourceId: string(created.Data.Value), Field: "rootModules"})
	require.NoError(t, err)
	require.Empty(t, data.Error)
	var ids []string
	for _, v := range data.Data.Array {
		ids = append(ids, string(v.Value))
	}
	return res.Asset.PlatformIds[0], ids
}

// The tie names a root module resource of the configuration asset with the
// id the configuration scan gives it. Both ends come from the real scans:
// the platform id from Connect of an HCL scan, the resource id from its
// terraform.rootModules.
func TestHclSource_DefaultSplitsAtTheRepositoryRoot(t *testing.T) {
	for _, tool := range fixtureTools {
		t.Run(tool, func(t *testing.T) {
			dir := fixtureCheckout(t, tool, true)
			src, err := connection.ParseHclSource(filepath.Join(dir, "live", "prod"), "")
			require.NoError(t, err)
			assert.Equal(t, connection.HclSourcePath, src.Form)
			assert.Equal(t, "live/prod", src.RootModuleDir)

			platformID, roots := scannedRootModules(t, dir)
			assert.Equal(t, platformID, src.PlatformID)
			assert.Equal(t, gitHclPlatformID(t, fixtureRemote), src.PlatformID, "the git integration's scan of the repository is the same asset")

			rel := src.Relationship(connection.StateResourceType, connection.StateResourceID)
			assert.Equal(t, connection.RootModuleResourceType, rel.ResourceType)
			assert.Contains(t, roots, rel.ResourceId)

			// A relative path names the same place.
			t.Chdir(dir)
			relSrc, err := connection.ParseHclSource("./live/prod/", "")
			require.NoError(t, err)
			assert.Equal(t, src.PlatformID, relSrc.PlatformID)
			assert.Equal(t, src.RootModuleDir, relSrc.RootModuleDir)
		})
	}
}

// Outside a git checkout the named directory is the configuration asset and
// the root module is ".".
func TestHclSource_OutsideACheckout(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", false)
	prod := filepath.Join(dir, "live", "prod")
	src, err := connection.ParseHclSource(prod, "")
	require.NoError(t, err)
	assert.Equal(t, ".", src.RootModuleDir)

	platformID, roots := scannedRootModules(t, prod)
	assert.Equal(t, platformID, src.PlatformID)
	assert.Contains(t, src.PlatformID, "/hash/")
	assert.Contains(t, roots, src.Relationship("", "").ResourceId)
}

// The configuration scanned at a directory below the repository root is
// named with DIR//SUB or with --root-module. Both forms give the identical
// tie, and it matches the scan of exactly that directory.
func TestHclSource_ExplicitRootModule(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", true)
	live := filepath.Join(dir, "live")
	platformID, roots := scannedRootModules(t, live)

	separator, err := connection.ParseHclSource(live+"//prod", "")
	require.NoError(t, err)
	flag, err := connection.ParseHclSource(live, "prod")
	require.NoError(t, err)
	assert.Equal(t, separator, flag, "the two forms are one tie")
	assert.Equal(t, platformID, flag.PlatformID, "no lookup above the named directory")
	assert.Equal(t, "prod", flag.RootModuleDir)
	assert.Contains(t, roots, flag.Relationship("", "").ResourceId)

	for _, value := range []string{live + "//", live + "//.", live + "///prod/.."} {
		src, err := connection.ParseHclSource(value, "")
		require.NoError(t, err, value)
		assert.Equal(t, ".", src.RootModuleDir, value)
	}
	src, err := connection.ParseHclSource(dir, "./live/prod/")
	require.NoError(t, err)
	assert.Equal(t, "live/prod", src.RootModuleDir, "cleaned like --root-modules")

	_, err = connection.ParseHclSource(live+"//prod", "prod")
	require.ErrorIs(t, err, connection.ErrInvalidRootModule)
	assert.Contains(t, err.Error(), "use one of the two")
}

// A git URL gives the platform id of the repository's scans, and the root
// module after // or from --root-module, alike.
func TestHclSource_GitURL(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", true)
	repoID, roots := scannedRootModules(t, dir)
	require.Equal(t, gitHclPlatformID(t, fixtureRemote), repoID)

	for _, tc := range []struct{ value, rootModule string }{
		{fixtureRemote + "//live/prod", ""},
		{fixtureRemote, "live/prod"},
		{"https://github.com/exampleorg/infra-repo.git//live/prod", ""},
		{"git::https://github.com/exampleorg/infra-repo//live/prod?ref=v1.2.0", ""},
		{"ssh://git@github.com/exampleorg/infra-repo.git//live/prod/", ""},
	} {
		t.Run(tc.value, func(t *testing.T) {
			src, err := connection.ParseHclSource(tc.value, tc.rootModule)
			require.NoError(t, err)
			assert.Equal(t, connection.HclSourceGit, src.Form)
			assert.Equal(t, repoID, src.PlatformID)
			assert.Equal(t, "live/prod", src.RootModuleDir)
			assert.Contains(t, roots, src.Relationship("", "").ResourceId)
		})
	}

	src, err := connection.ParseHclSource(fixtureRemote, "")
	require.NoError(t, err)
	assert.Equal(t, ".", src.RootModuleDir)

	_, err = connection.ParseHclSource(fixtureRemote+"//live/prod", "live/prod")
	require.ErrorIs(t, err, connection.ErrInvalidRootModule)
}

func parseCLI(t *testing.T, connector string, args []string, flags map[string]any) (*inventory.Config, error) {
	t.Helper()
	req := &plugin.ParseCLIReq{Connector: connector, Args: args, Flags: map[string]*llx.Primitive{}}
	for k, v := range flags {
		switch v := v.(type) {
		case string:
			req.Flags[k] = llx.StringPrimitive(v)
		case []string:
			req.Flags[k] = llx.ArrayPrimitiveT(v, llx.StringPrimitive, types.String)
		}
	}
	res, err := (&Service{}).ParseCLI(req)
	if err != nil {
		return nil, err
	}
	return res.Asset.Connections[0], nil
}

func TestParseCLI_HclSourceAndWorkspace(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", true)
	stateFile := filepath.Join("testdata", "hcl-source", "terraform", "state-default.json")
	prod := filepath.Join(dir, "live", "prod")
	const mrn = "//assets.api.mondoo.app/spaces/test-space/assets/2fP8ePJQrB4vVyPUgA1ZbAkXnZl"

	for _, connector := range []string{"terraform", "opentofu"} {
		t.Run(connector, func(t *testing.T) {
			ok := func(args []string, flags map[string]any) *inventory.Config {
				t.Helper()
				conf, err := parseCLI(t, connector, args, flags)
				require.NoError(t, err)
				return conf
			}
			refused := func(args []string, flags map[string]any, msg string) {
				t.Helper()
				_, err := parseCLI(t, connector, args, flags)
				require.Error(t, err)
				assert.Contains(t, err.Error(), msg)
			}

			conf := ok([]string{"state", stateFile}, map[string]any{"hcl-source": prod, "workspace": "staging"})
			assert.Equal(t, prod, conf.Options[connection.OptionHclSource])
			assert.Equal(t, "staging", conf.Options[connection.OptionWorkspace])

			// The explicit forms are stored as one, so the connection reads
			// the same tie whichever was typed.
			a := ok([]string{"state", stateFile}, map[string]any{"hcl-source": dir + "//live/prod", "workspace": "default"})
			b := ok([]string{"state", stateFile}, map[string]any{"hcl-source": dir, "root-module": "live/prod", "workspace": "default"})
			assert.Equal(t, a.Options, b.Options)
			assert.Equal(t, dir+"//live/prod", b.Options[connection.OptionHclSource])

			conf = ok([]string{"plan", stateFile}, map[string]any{"hcl-source": fixtureRemote + "//live/prod", "workspace": "default"})
			assert.Equal(t, PlanConnectionType, conf.Type)
			conf = ok([]string{"state", stateFile}, map[string]any{"hcl-source": mrn, "root-module": "live/prod", "workspace": "default"})
			assert.Equal(t, "live/prod", conf.Options[connection.OptionRootModule])

			conf = ok([]string{"state", stateFile}, map[string]any{"workspace": "default"})
			assert.NotContains(t, conf.Options, connection.OptionHclSource)
			assert.Equal(t, "default", conf.Options[connection.OptionWorkspace])

			refused([]string{"state", stateFile}, map[string]any{"hcl-source": "./does-not-exist", "workspace": "default"},
				"is not an existing directory, a git URL or an asset MRN")
			refused([]string{"state", stateFile}, map[string]any{"hcl-source": dir + "//live/prod", "root-module": "live/prod", "workspace": "default"},
				"use one of the two")
			refused([]string{"state", stateFile}, map[string]any{"root-module": "live/prod", "workspace": "default"},
				"give --hcl-source as well")
			refused([]string{"state", stateFile}, map[string]any{"hcl-source": dir, "root-module": "live/prod,live/staging", "workspace": "default"},
				"a state or plan comes from one root module")
			refused([]string{"state", stateFile}, map[string]any{"hcl-source": dir, "root-module": "/live/prod", "workspace": "default"},
				"is not inside the configuration")
			refused([]string{"state", stateFile}, map[string]any{"hcl-source": dir, "root-module": "../live", "workspace": "default"},
				"is not inside the configuration")
			refused([]string{"state", stateFile}, map[string]any{"hcl-source": dir, "root-module": "live/nope", "workspace": "default"},
				"is not a directory")
			refused([]string{"state", stateFile}, map[string]any{"root-modules": []string{"live/prod"}, "workspace": "default"},
				"--root-module")
			// Measured: `terraform workspace new a/b` (Terraform v1.17.3) and
			// `tofu workspace new a/b` (OpenTofu v1.13.11) both refuse the name.
			refused([]string{"state", stateFile}, map[string]any{"workspace": "a/b"}, "invalid --workspace")

			refused([]string{dir}, map[string]any{"hcl-source": prod, "workspace": "default"}, "--hcl-source applies to a state or a plan")
			refused([]string{dir}, map[string]any{"root-module": "live/prod", "workspace": "default"}, "--root-modules")
			refused([]string{dir}, map[string]any{"workspace": "staging"}, "--workspace applies to a state or a plan")
			conf = ok([]string{dir}, map[string]any{"workspace": "default"})
			assert.NotContains(t, conf.Options, connection.OptionWorkspace, "a configuration has no workspace")
		})
	}
}

// connectFixture parses a command line the way the CLI does and connects it.
func connectFixture(t *testing.T, connector string, args []string, flags map[string]any) (*Service, *plugin.ConnectRes) {
	t.Helper()
	conf, err := parseCLI(t, connector, args, flags)
	require.NoError(t, err)
	srv := &Service{Service: plugin.NewService()}
	res, err := srv.Connect(&plugin.ConnectReq{Asset: &inventory.Asset{Connections: []*inventory.Config{conf}}}, nil)
	require.NoError(t, err)
	return srv, res
}

func readField(t *testing.T, srv *Service, res *plugin.ConnectRes, resource, field string) *llx.RawData {
	t.Helper()
	created, err := srv.GetData(&plugin.DataReq{Connection: res.Id, Resource: resource})
	require.NoError(t, err)
	data, err := srv.GetData(&plugin.DataReq{Connection: res.Id, Resource: resource, ResourceId: string(created.Data.Value), Field: field})
	require.NoError(t, err)
	require.Empty(t, data.Error)
	return data.Data.RawData()
}

// A state or plan scanned with --hcl-source and --workspace reads both in
// MQL, resolves hclSource to the configuration asset, and carries the
// relationship to the root module. Two workspaces of one root module are
// told apart. The same for OpenTofu.
func TestHclSource_StateAndPlanScans(t *testing.T) {
	for _, tool := range fixtureTools {
		t.Run(tool, func(t *testing.T) {
			dir := fixtureCheckout(t, tool, true)
			prod := filepath.Join(dir, "live", "prod")
			repoID, roots := scannedRootModules(t, dir)
			fixtures := filepath.Join("testdata", "hcl-source", tool)

			for _, ws := range []string{"default", "staging"} {
				t.Run(ws, func(t *testing.T) {
					srv, res := connectFixture(t, tool, []string{"state", filepath.Join(fixtures, "state-"+ws+".json")},
						map[string]any{"hcl-source": prod, "workspace": ws})
					assert.Equal(t, tool+"-state", res.Asset.Platform.Name)
					// Measured: each state's `workspace` output holds
					// terraform.workspace as the tool saw it, a check that
					// does not go through the code under test.
					assert.Equal(t, ws, readField(t, srv, res, "terraform.state", "workspace").Value)

					ref, ok := readField(t, srv, res, "terraform.state", "hclSource").Value.(*llx.AssetValue)
					require.True(t, ok, "hclSource is an asset reference")
					assert.Equal(t, connection.StateResourceType, ref.ResourceType)
					assert.Equal(t, connection.StateResourceID, ref.ResourceId)

					// The reference resolves to the repository's HCL asset and
					// connects; its root modules hold the one the tie names.
					target, err := srv.ResolveAsset(&plugin.ResolveAssetReq{Connection: res.Id, ResourceType: ref.ResourceType, ResourceId: ref.ResourceId})
					require.NoError(t, err)
					require.NotNil(t, target.Asset)
					assert.Equal(t, []string{repoID}, target.Asset.PlatformIds)
					hclSrv := &Service{Service: plugin.NewService()}
					hcl, err := hclSrv.Connect(&plugin.ConnectReq{Asset: target.Asset}, nil)
					require.NoError(t, err)
					assert.Equal(t, tool+"-hcl", hcl.Asset.Platform.Name)
					assert.Equal(t, []string{repoID}, hcl.Asset.PlatformIds)

					// hclRootModule names the root module the relationship
					// points at, and the configuration asset finds it by that
					// id before anything there listed its root modules.
					rm, ok := readField(t, srv, res, "terraform.state", "hclRootModule").Value.(llx.Resource)
					require.True(t, ok, "hclRootModule is a resource")
					assert.Equal(t, connection.RootModuleResourceType, rm.MqlName())
					assert.Equal(t, "terraform.rootModule/live/prod", rm.MqlID())
					dir, err := hclSrv.GetData(&plugin.DataReq{Connection: hcl.Id, Resource: rm.MqlName(), ResourceId: rm.MqlID(), Field: "dir"})
					require.NoError(t, err)
					require.Empty(t, dir.Error)
					assert.Equal(t, "live/prod", string(dir.Data.Value))
					calls, err := hclSrv.GetData(&plugin.DataReq{Connection: hcl.Id, Resource: rm.MqlName(), ResourceId: rm.MqlID(), Field: "moduleCalls"})
					require.NoError(t, err)
					require.Empty(t, calls.Error)
					assert.Len(t, calls.Data.Array, 1, "the root module as the configuration scan builds it, with its module call")
					// The states of the root module are on the state assets;
					// the configuration's provider holds none of them and
					// asks the runtime for the ones whose relationship points
					// here. A runtime that predates that reads null.
					for field, source := range map[string]string{"states": connection.StateResourceType, "plans": connection.PlanResourceType} {
						inverse, err := hclSrv.GetData(&plugin.DataReq{Connection: hcl.Id, Resource: rm.MqlName(), ResourceId: rm.MqlID(), Field: field})
						require.NoError(t, err)
						require.Empty(t, inverse.Error)
						assert.Equal(t, source, inverse.RelatedSources, field)
						assert.Nil(t, inverse.Data.RawData().Value, field)
					}

					require.Len(t, res.Asset.Relationships, 1)
					rel := res.Asset.Relationships[0]
					assert.Equal(t, rel.ResourceType, rm.MqlName(), "the field and the relationship name one resource")
					assert.Equal(t, rel.ResourceId, rm.MqlID())
					assert.Equal(t, []string{repoID}, rel.Asset.PlatformIds)
					assert.Equal(t, connection.RootModuleResourceType, rel.ResourceType)
					assert.Equal(t, "terraform.rootModule/live/prod", rel.ResourceId)
					assert.Contains(t, roots, rel.ResourceId)
					assert.Equal(t, connection.StateResourceType, rel.FromResourceType)
					assert.Equal(t, connection.StateResourceID, rel.FromResourceId)
					assert.Empty(t, rel.Kind)
					assert.Nil(t, rel.Attributes)
					require.NoError(t, rel.Validate())
				})
			}

			t.Run("plan", func(t *testing.T) {
				srv, res := connectFixture(t, tool, []string{"plan", filepath.Join(fixtures, "plan-staging.json")},
					map[string]any{"hcl-source": prod, "workspace": "staging"})
				assert.Equal(t, "staging", readField(t, srv, res, "terraform.plan", "workspace").Value)
				ref, ok := readField(t, srv, res, "terraform.plan", "hclSource").Value.(*llx.AssetValue)
				require.True(t, ok)
				assert.Equal(t, connection.PlanResourceType, ref.ResourceType)
				rm, ok := readField(t, srv, res, "terraform.plan", "hclRootModule").Value.(llx.Resource)
				require.True(t, ok, "hclRootModule is a resource")
				assert.Equal(t, "terraform.rootModule/live/prod", rm.MqlID())
				require.Len(t, res.Asset.Relationships, 1)
				assert.Equal(t, connection.PlanResourceType, res.Asset.Relationships[0].FromResourceType)
				assert.Equal(t, "terraform.rootModule/live/prod", res.Asset.Relationships[0].ResourceId)
			})

			// Without the flag the state scans as before and says it is not
			// tied: the reference is null, and the workspace is the default.
			t.Run("no flag", func(t *testing.T) {
				srv, res := connectFixture(t, tool, []string{"state", filepath.Join(fixtures, "state-staging.json")},
					map[string]any{"workspace": "default"})
				assert.Nil(t, readField(t, srv, res, "terraform.state", "hclSource").Value)
				assert.Nil(t, readField(t, srv, res, "terraform.state", "hclRootModule").Value)
				assert.Equal(t, "default", readField(t, srv, res, "terraform.state", "workspace").Value)
				assert.Empty(t, res.Asset.Relationships)
			})
		})
	}
}

// A git URL and an MRN identify the configuration without a connection to
// it: the relationship is stored, the reference does not resolve live.
func TestHclSource_RelationshipWithoutConnection(t *testing.T) {
	const mrn = "//assets.api.mondoo.app/spaces/test-space/assets/2fP8ePJQrB4vVyPUgA1ZbAkXnZl"
	state := filepath.Join("testdata", "hcl-source", "terraform", "state-default.json")
	for _, tc := range []struct {
		name  string
		flags map[string]any
		want  *inventory.Asset
		root  string
	}{
		{"git URL", map[string]any{"hcl-source": fixtureRemote + "//live/prod"}, &inventory.Asset{PlatformIds: []string{gitHclPlatformID(t, fixtureRemote)}}, "terraform.rootModule/live/prod"},
		{"MRN", map[string]any{"hcl-source": mrn}, &inventory.Asset{Mrn: mrn}, "terraform.rootModule/."},
		{"MRN and root module", map[string]any{"hcl-source": mrn, "root-module": "live/prod"}, &inventory.Asset{Mrn: mrn}, "terraform.rootModule/live/prod"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.flags["workspace"] = "default"
			srv, res := connectFixture(t, "terraform", []string{"state", state}, tc.flags)
			require.Len(t, res.Asset.Relationships, 1)
			rel := res.Asset.Relationships[0]
			assert.Equal(t, tc.want.PlatformIds, rel.Asset.PlatformIds)
			assert.Equal(t, tc.want.Mrn, rel.Asset.Mrn)
			assert.Equal(t, tc.root, rel.ResourceId)

			target, err := srv.ResolveAsset(&plugin.ResolveAssetReq{Connection: res.Id, ResourceType: connection.StateResourceType, ResourceId: connection.StateResourceID})
			require.NoError(t, err)
			assert.Nil(t, target.Asset)

			// The root module is still named; reading it needs a recording
			// of the configuration asset.
			rm, ok := readField(t, srv, res, "terraform.state", "hclRootModule").Value.(llx.Resource)
			require.True(t, ok)
			assert.Equal(t, tc.root, rm.MqlID())
		})
	}
}
