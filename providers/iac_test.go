// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/go-git/go-git/v5"
	gitconfig "github.com/go-git/go-git/v5/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	iacconn "go.mondoo.com/mql/providers/iac/connection"
	"go.mondoo.com/mql/types"
)

func iacListFlag(values ...string) *llx.Primitive {
	prims := make([]*llx.Primitive, 0, len(values))
	for _, v := range values {
		prims = append(prims, llx.StringPrimitive(v))
	}
	return llx.ArrayPrimitive(prims, types.String)
}

func parseIacCLI(t *testing.T, flags map[string]*llx.Primitive) *inventory.Config {
	t.Helper()
	res, err := (&iacProviderService{}).ParseCLI(&plugin.ParseCLIReq{Args: []string{"./repo"}, Flags: flags})
	require.NoError(t, err)
	require.Len(t, res.Asset.Connections, 1)
	return res.Asset.Connections[0]
}

// Synthetic: the --iac-ignore shapes the CLI can send; no target showed this.
func TestIacParseCLIIgnore(t *testing.T) {
	t.Run("absent keeps the defaults", func(t *testing.T) {
		conf := parseIacCLI(t, nil)
		_, set := conf.Options[iacconn.OptionIgnore]
		assert.False(t, set)
		assert.Equal(t, iacconn.DefaultIgnore, iacIgnore(conf))
	})

	t.Run("an empty value is an empty set", func(t *testing.T) {
		conf := parseIacCLI(t, map[string]*llx.Primitive{"iac-ignore": iacListFlag("")})
		assert.Empty(t, iacIgnore(conf))
	})

	t.Run("values replace the defaults", func(t *testing.T) {
		conf := parseIacCLI(t, map[string]*llx.Primitive{"iac-ignore": iacListFlag("build", "", "out")})
		assert.Equal(t, []string{"build", "out"}, iacIgnore(conf))
	})
}

// Synthetic: the --discover shapes the CLI or a caller can send; no target
// showed this.
func TestParseIacDiscover(t *testing.T) {
	assert.Equal(t, []string{DiscoveryAuto}, parseIacDiscover(nil).Targets)
	// A key present with a nil value must not panic.
	assert.Equal(t, []string{DiscoveryAuto}, parseIacDiscover(map[string]*llx.Primitive{"discover": nil}).Targets)
	assert.Equal(t, []string{"k8s", "helm"}, parseIacDiscover(map[string]*llx.Primitive{"discover": iacListFlag("k8s", "helm")}).Targets)
}

func iacSelectionUniverse() map[string][]TargetDiscovery {
	installed := Providers{
		"tf":  testProvider("terraform", iacOptIn("terraform", true), iacOptIn("opentofu", true)),
		"k8s": testProvider("k8s", iacOptIn("k8s", true)),
	}
	defaults := Providers{
		"helm": testProvider("helm", iacOptIn("helm", true)),
	}
	return TargetUniverse("iac", installed, defaults)
}

// ensureInstalled reaches every provider but the ones named, and counts the
// questions per provider.
func ensureInstalled(calls map[string]int, unreachable ...string) func(TargetDiscovery) error {
	return func(d TargetDiscovery) error {
		calls[d.Provider.Name]++
		for _, name := range unreachable {
			if d.Provider.Name == name {
				return errors.New("cannot find installed provider for " + name)
			}
		}
		return nil
	}
}

func optInNames(optIns []plugin.TargetOptIn) []string {
	names := make([]string, 0, len(optIns))
	for _, o := range optIns {
		names = append(names, o.Discovery)
	}
	return names
}

// Synthetic: a default discovery whose provider is not installed, with
// auto-update off; no target showed this.
func TestSelectIacOptInsDropsUnreachableDefaults(t *testing.T) {
	calls := map[string]int{}
	optIns, err := selectIacOptIns(iacSelectionUniverse(),
		&inventory.Discovery{Targets: []string{DiscoveryAuto}}, ensureInstalled(calls, "helm"))
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"k8s", "opentofu", "terraform"}, optInNames(optIns))
	// One question per provider, even for terraform's two opt-ins.
	assert.Equal(t, map[string]int{"terraform": 1, "k8s": 1, "helm": 1}, calls)

	// No Discover at all is the same default set.
	optIns, err = selectIacOptIns(iacSelectionUniverse(), nil, ensureInstalled(map[string]int{}, "helm"))
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"k8s", "opentofu", "terraform"}, optInNames(optIns))
}

// Synthetic: an explicitly named discovery whose provider cannot be reached;
// no target showed this.
func TestSelectIacOptInsFailsForAnUnreachableNamedDiscovery(t *testing.T) {
	_, err := selectIacOptIns(iacSelectionUniverse(),
		&inventory.Discovery{Targets: []string{"helm", "k8s"}}, ensureInstalled(map[string]int{}, "helm"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "helm (helm)")
	assert.NotContains(t, err.Error(), "k8s")
}

// Synthetic: `--discover ""`; no target showed this.
func TestSelectIacOptInsEmptyDiscoverSelectsNothing(t *testing.T) {
	calls := map[string]int{}
	discover := parseIacDiscover(map[string]*llx.Primitive{"discover": iacListFlag("")})
	optIns, err := selectIacOptIns(iacSelectionUniverse(), discover, ensureInstalled(calls))
	require.NoError(t, err)
	assert.Empty(t, optIns)
	assert.Empty(t, calls)
}

// Synthetic: unknown discovery names; no target showed this.
func TestSelectIacOptInsRejectsUnknownNames(t *testing.T) {
	_, err := selectIacOptIns(iacSelectionUniverse(),
		&inventory.Discovery{Targets: []string{"nosuchtool"}}, ensureInstalled(map[string]int{}))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nosuchtool")
}

func newIacTestAsset(name string) (*inventory.Asset, *inventory.Config) {
	conf := &inventory.Config{Type: iacconn.ConnectionType}
	return &inventory.Asset{Name: name, Connections: []*inventory.Config{conf}}, conf
}

// Synthetic: a project outside any git checkout; no target showed this.
func TestIacDetectAssetOutsideGit(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "infra")
	require.NoError(t, os.Mkdir(dir, 0o755))

	asset, conf := newIacTestAsset("")
	iacDetectAsset(asset, conf, dir)
	assert.Equal(t, "IaC project infra", asset.Name)
	require.Len(t, asset.PlatformIds, 1)
	assert.Contains(t, asset.PlatformIds[0], "//platformid.api.mondoo.app/runtime/iac/hash/")
	assert.Equal(t, asset.PlatformIds[0], conf.PlatformId)

	// --asset-name is kept.
	named, namedConf := newIacTestAsset("prod network")
	iacDetectAsset(named, namedConf, dir)
	assert.Equal(t, "prod network", named.Name)
	assert.Equal(t, asset.PlatformIds, named.PlatformIds)
}

// Synthetic: a project inside a git checkout with an origin remote; no target
// showed this.
func TestIacDetectAssetInsideGit(t *testing.T) {
	repoRoot := t.TempDir()
	repo, err := git.PlainInit(repoRoot, false)
	require.NoError(t, err)
	_, err = repo.CreateRemote(&gitconfig.RemoteConfig{
		Name: "origin",
		URLs: []string{"git@github.com:example-org/infra.git"},
	})
	require.NoError(t, err)
	dir := filepath.Join(repoRoot, "deploy")
	require.NoError(t, os.Mkdir(dir, 0o755))

	asset, conf := newIacTestAsset("")
	iacDetectAsset(asset, conf, dir)

	want := "//platformid.api.mondoo.app/runtime/iac/domain/github.com/org/example-org/repo/infra/path/deploy"
	assert.Equal(t, []string{want}, asset.PlatformIds)
	assert.Equal(t, want, conf.PlatformId)
	assert.Equal(t, "IaC project example-org/infra/deploy", asset.Name)
	assert.Equal(t, "https://github.com/example-org/infra", asset.Labels[plugin.GitUrlOptionKey])

	// --asset-name is kept inside a checkout too.
	named, namedConf := newIacTestAsset("prod network")
	iacDetectAsset(named, namedConf, dir)
	assert.Equal(t, "prod network", named.Name)
	assert.Equal(t, []string{want}, named.PlatformIds)
}
