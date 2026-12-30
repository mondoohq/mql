// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/terraform/connection"
)

const tiedPrefix = "//platformid.api.mondoo.app/runtime/terraform/"

// scanIDs connects a state or plan the way the CLI does and returns the
// platform ids of its asset.
func scanIDs(t *testing.T, connector, kind, file string, flags map[string]any) []string {
	t.Helper()
	_, res := connectFixture(t, connector, []string{kind, file}, flags)
	return res.Asset.PlatformIds
}

// tiedIDs scans a tied state or plan and returns its path id and its stable
// id. The path id must be the one an untied scan of the same file sends.
func tiedIDs(t *testing.T, connector, kind, file string, flags map[string]any) (string, string) {
	t.Helper()
	ids := scanIDs(t, connector, kind, file, flags)
	require.Len(t, ids, 2, "a tied scan sends the path id and the stable id")
	pathID, _, _ := connection.PathPlatformID(file)
	assert.Equal(t, pathID, ids[0], "the path id comes first and is unchanged")
	return ids[0], ids[1]
}

func fixtureFile(tool, name string) string {
	return filepath.Join("testdata", "hcl-source", tool, name)
}

// The stable id's string form is pinned for one example, so that a change to
// it shows in review: a change splits every tied asset in two.
func TestTiedPlatformID_Form(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", true)
	_, s := tiedIDs(t, "terraform", "state", fixtureFile("terraform", "state-default.json"),
		map[string]any{"hcl-source": filepath.Join(dir, "live", "prod"), "workspace": "prod"})
	assert.Equal(t,
		"//platformid.api.mondoo.app/runtime/terraform/state/domain/github.com/org/exampleorg/repo/infra-repo/workspace/prod/root/live/prod", s)
}

// Inside a git checkout, every spelling of one root module gives one id:
// the directory, the configuration with // or with --root-module at the
// repository root or below it, and the repository's git URL.
func TestTiedPlatformID_OneIDPerRootModule(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", true)
	state := fixtureFile("terraform", "state-default.json")
	spellings := []map[string]any{
		{"hcl-source": filepath.Join(dir, "live", "prod")},
		{"hcl-source": dir + "//live/prod"},
		{"hcl-source": dir, "root-module": "live/prod"},
		{"hcl-source": filepath.Join(dir, "live") + "//prod"},
		{"hcl-source": filepath.Join(dir, "live"), "root-module": "prod"},
		{"hcl-source": fixtureRemote + "//live/prod"},
		{"hcl-source": "https://github.com/exampleorg/infra-repo//live/prod?ref=v1.2.0"},
		{"hcl-source": fixtureRemote, "root-module": "live/prod"},
	}
	var want string
	for i, flags := range spellings {
		flags["workspace"] = "prod"
		_, s := tiedIDs(t, "terraform", "state", state, flags)
		if i == 0 {
			want = s
			continue
		}
		assert.Equal(t, want, s, "%v", flags)
	}
}

func TestTiedPlatformID_Workspace(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", true)
	prod := filepath.Join(dir, "live", "prod")
	state := fixtureFile("terraform", "state-default.json")

	// --workspace arrives with its default from the CLI; a caller that sends
	// no flag at all gets the same.
	_, none := tiedIDs(t, "terraform", "state", state, map[string]any{"hcl-source": prod})
	_, def := tiedIDs(t, "terraform", "state", state, map[string]any{"hcl-source": prod, "workspace": "default"})
	assert.Equal(t, def, none, "no --workspace is the default workspace")
	assert.True(t, strings.HasSuffix(def, "/workspace/default/root/live/prod"), def)

	_, staging := tiedIDs(t, "terraform", "state", fixtureFile("terraform", "state-staging.json"),
		map[string]any{"hcl-source": prod, "workspace": "staging"})
	assert.NotEqual(t, def, staging, "two workspaces of one root module are two states")
}

func TestTiedPlatformID_TwoRootModules(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", true)
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "live", "staging"), 0o755))
	state := fixtureFile("terraform", "state-default.json")
	_, prod := tiedIDs(t, "terraform", "state", state, map[string]any{"hcl-source": filepath.Join(dir, "live", "prod"), "workspace": "default"})
	_, staging := tiedIDs(t, "terraform", "state", state, map[string]any{"hcl-source": filepath.Join(dir, "live", "staging"), "workspace": "default"})
	assert.NotEqual(t, prod, staging)
}

// A checkout whose remote names no repository is identified by the hash of
// its root, the hash a path id takes of it, and the root module by its path
// from there, so the root module still has one id however it is spelled.
func TestTiedPlatformID_CheckoutWithoutRemote(t *testing.T) {
	dir := t.TempDir()
	initCheckout(t, dir, "")
	copyTree(t, filepath.Join("testdata", "hcl-source", "terraform"), dir)
	rootID, gc, found := connection.PathPlatformID(dir)
	require.True(t, found)
	require.False(t, gc.HasRepository())
	require.True(t, strings.HasPrefix(rootID, tiedPrefix+"hash/"), rootID)
	rootHash := strings.TrimPrefix(rootID, tiedPrefix+"hash/")

	state := fixtureFile("terraform", "state-default.json")
	_, s := tiedIDs(t, "terraform", "state", state, map[string]any{"hcl-source": filepath.Join(dir, "live", "prod"), "workspace": "default"})
	assert.Equal(t, tiedPrefix+"state/hash/"+rootHash+"/workspace/default/root/live/prod", s)

	for _, flags := range []map[string]any{
		{"hcl-source": dir + "//live/prod"},
		{"hcl-source": filepath.Join(dir, "live") + "//prod"},
		{"hcl-source": dir, "root-module": "live/prod"},
	} {
		flags["workspace"] = "default"
		_, other := tiedIDs(t, "terraform", "state", state, flags)
		assert.Equal(t, s, other, "%v", flags)
	}
}

// Outside a git checkout the named directory is the anchor, by the hash of
// its path, and the root module is ".". The same state file at two paths,
// tied to the same root module and workspace, sends one stable id and two
// path ids.
func TestTiedPlatformID_OutsideACheckout(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", false)
	prod := filepath.Join(dir, "live", "prod")
	prodID, _, found := connection.PathPlatformID(prod)
	require.False(t, found)
	prodHash := strings.TrimPrefix(prodID, tiedPrefix+"hash/")

	data, err := os.ReadFile(fixtureFile("terraform", "state-default.json"))
	require.NoError(t, err)
	var paths, stables []string
	for range 2 {
		file := filepath.Join(t.TempDir(), "prod.tfstate.json")
		require.NoError(t, os.WriteFile(file, data, 0o600))
		p, s := tiedIDs(t, "terraform", "state", file, map[string]any{"hcl-source": prod, "workspace": "default"})
		paths = append(paths, p)
		stables = append(stables, s)
	}
	assert.Equal(t, tiedPrefix+"state/hash/"+prodHash+"/workspace/default/root/.", stables[0])
	assert.Equal(t, stables[0], stables[1], "one state, one stable id")
	assert.NotEqual(t, paths[0], paths[1], "two paths, two path ids")
}

// Without --hcl-source a state or plan sends its path id only, as before.
func TestTiedPlatformID_Untied(t *testing.T) {
	for _, tc := range []struct{ kind, file string }{
		{"state", fixtureFile("terraform", "state-default.json")},
		{"plan", fixtureFile("terraform", "plan-staging.json")},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			pathID, _, _ := connection.PathPlatformID(tc.file)
			assert.Equal(t, []string{pathID}, scanIDs(t, "terraform", tc.kind, tc.file, map[string]any{"workspace": "default"}))
		})
	}
}

// A caller that names the asset's platform ids keeps exactly those.
func TestTiedPlatformID_CallerIDsKept(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", true)
	conf, err := parseCLI(t, "terraform", []string{"state", fixtureFile("terraform", "state-default.json")},
		map[string]any{"hcl-source": filepath.Join(dir, "live", "prod"), "workspace": "default"})
	require.NoError(t, err)
	const own = "//platformid.api.mondoo.app/runtime/terraform/hash/caller"
	asset := &inventory.Asset{PlatformIds: []string{own}, Connections: []*inventory.Config{conf}}
	res, err := (&Service{Service: plugin.NewService()}).Connect(&plugin.ConnectReq{Asset: asset}, nil)
	require.NoError(t, err)
	assert.Equal(t, []string{own}, res.Asset.PlatformIds)
}

// OpenTofu gives the stable id Terraform gives for the same tie: the id
// names the root module, not the tool that applied it.
func TestTiedPlatformID_OpenTofu(t *testing.T) {
	dir := fixtureCheckout(t, "terraform", true)
	flags := func() map[string]any {
		return map[string]any{"hcl-source": filepath.Join(dir, "live", "prod"), "workspace": "staging"}
	}
	_, tf := tiedIDs(t, "terraform", "state", fixtureFile("terraform", "state-staging.json"), flags())
	_, tofu := tiedIDs(t, "opentofu", "state", fixtureFile("opentofu", "state-staging.json"), flags())
	assert.Equal(t, tf, tofu)

	_, tfPlan := tiedIDs(t, "terraform", "plan", fixtureFile("terraform", "plan-staging.json"), flags())
	_, tofuPlan := tiedIDs(t, "opentofu", "plan", fixtureFile("opentofu", "plan-staging.json"), flags())
	assert.Equal(t, tfPlan, tofuPlan)
}

// A tied plan has a stable id of its own kind: the state's id of the same
// root module and workspace with plan in place of state, never the state's.
func TestTiedPlatformID_Plan(t *testing.T) {
	for _, tool := range fixtureTools {
		t.Run(tool, func(t *testing.T) {
			dir := fixtureCheckout(t, tool, true)
			flags := func() map[string]any {
				return map[string]any{"hcl-source": filepath.Join(dir, "live", "prod"), "workspace": "staging"}
			}
			_, state := tiedIDs(t, tool, "state", fixtureFile(tool, "state-staging.json"), flags())
			_, plan := tiedIDs(t, tool, "plan", fixtureFile(tool, "plan-staging.json"), flags())
			assert.NotEqual(t, state, plan)
			assert.Equal(t, strings.Replace(state, tiedPrefix+"state/", tiedPrefix+"plan/", 1), plan)
			assert.True(t, strings.HasPrefix(plan, tiedPrefix+"plan/domain/"), plan)
		})
	}
}

// The MRN of the configuration's asset is carried in the stable id with the
// root module relative to that asset, "." without --root-module.
func TestTiedPlatformID_Mrn(t *testing.T) {
	const mrn = "//assets.api.mondoo.app/spaces/test-space/assets/2fP8ePJQrB4vVyPUgA1ZbAkXnZl"
	state := fixtureFile("terraform", "state-default.json")

	_, s := tiedIDs(t, "terraform", "state", state, map[string]any{"hcl-source": mrn, "workspace": "prod"})
	assert.Equal(t, tiedPrefix+"state/mrn/assets.api.mondoo.app/spaces/test-space/assets/2fP8ePJQrB4vVyPUgA1ZbAkXnZl/workspace/prod/root/.", s)

	_, s = tiedIDs(t, "terraform", "state", state, map[string]any{"hcl-source": mrn, "root-module": "live/prod", "workspace": "prod"})
	assert.Equal(t, tiedPrefix+"state/mrn/assets.api.mondoo.app/spaces/test-space/assets/2fP8ePJQrB4vVyPUgA1ZbAkXnZl/workspace/prod/root/live/prod", s)

	_, p := tiedIDs(t, "terraform", "plan", fixtureFile("terraform", "plan-staging.json"), map[string]any{"hcl-source": mrn, "root-module": "live/prod", "workspace": "prod"})
	assert.Equal(t, tiedPrefix+"plan/mrn/assets.api.mondoo.app/spaces/test-space/assets/2fP8ePJQrB4vVyPUgA1ZbAkXnZl/workspace/prod/root/live/prod", p)
}
