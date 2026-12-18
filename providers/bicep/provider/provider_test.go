// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/bicep/connection"
)

// parseNameFromPath used to call filepath.Abs(name) — i.e. on the
// "." sentinel instead of the original path argument — so the asset
// name read "Bicep file .". The fix passes `file` to Abs so the
// directory basename is recovered.
func TestParseNameFromPath_DotResolvesToBasename(t *testing.T) {
	dir := t.TempDir()
	cwd, err := os.Getwd()
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chdir(cwd) })

	require.NoError(t, os.Chdir(dir))
	got := parseNameFromPath(".")
	// On macOS, t.TempDir() can live under /var/folders/... which is a
	// symlink to /private/var/...; resolve both before comparing.
	expected, _ := filepath.EvalSymlinks(dir)
	gotExpected := "directory " + filepath.Base(expected)
	assert.Equal(t, gotExpected, got, "bare `.` should resolve to the directory basename")
}

func TestParseNameFromPath_FileStripsExtension(t *testing.T) {
	dir := t.TempDir()
	bicepFile := filepath.Join(dir, "main.bicep")
	require.NoError(t, os.WriteFile(bicepFile, []byte("// empty"), 0o644))

	assert.Equal(t, "main", parseNameFromPath(bicepFile))
}

func TestParseNameFromPath_MissingFileFallsBack(t *testing.T) {
	assert.Equal(t, "doesnotexist", parseNameFromPath("/no/such/path/doesnotexist.bicep"))
}

const armTemplate = `{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "resources": []
}`

// detectFor connects to path and runs detect on an asset whose name is preset
// to name ("" for none).
func detectFor(t *testing.T, path, name string) *inventory.Asset {
	t.Helper()
	asset := &inventory.Asset{
		Name:        name,
		Connections: []*inventory.Config{{Type: "bicep", Options: map[string]string{"path": path}}},
	}
	conn, err := connection.NewBicepConnection(0, asset, asset.Connections[0])
	require.NoError(t, err)
	require.NoError(t, (&Service{}).detect(asset, conn))
	return asset
}

// Synthetic: the name from --asset-name or an inventory is kept.
func TestDetectKeepsPresetAssetName(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.bicep"), []byte("param x string\n"), 0o644))

	assert.Equal(t, "my-infra", detectFor(t, dir, "my-infra").Name)
	assert.Equal(t, "Bicep file main", detectFor(t, filepath.Join(dir, "main.bicep"), "").Name)
}

// Synthetic: an asset holding only ARM template JSON is named as an ARM
// template, not a Bicep file.
func TestDetectNamesARMOnlyAsset(t *testing.T) {
	dir := t.TempDir()
	tmpl := filepath.Join(dir, "azuredeploy.json")
	require.NoError(t, os.WriteFile(tmpl, []byte(armTemplate), 0o644))

	assert.Equal(t, "ARM template azuredeploy", detectFor(t, tmpl, "").Name)
	assert.Equal(t, "ARM template directory "+filepath.Base(dir), detectFor(t, dir, "").Name)

	// A directory with Bicep source next to the template is a Bicep asset.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "main.bicep"), []byte("param x string\n"), 0o644))
	assert.Equal(t, "Bicep file directory "+filepath.Base(dir), detectFor(t, dir, "").Name)
}

// gitCheckout turns dir into a git checkout with the given origin remote and
// commits everything in it on master. It returns the commit hash.
func gitCheckout(t *testing.T, dir, origin string) string {
	t.Helper()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	_, err = repo.CreateRemote(&config.RemoteConfig{Name: git.DefaultRemoteName, URLs: []string{origin}})
	require.NoError(t, err)
	wt, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, wt.AddWithOptions(&git.AddOptions{All: true}))
	hash, err := wt.Commit("seed", &git.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Unix(0, 0)}})
	require.NoError(t, err)
	return hash.String()
}

// Synthetic: a Bicep folder inside a git checkout is identified by the
// repository and its path in it, and labelled with the repository URL, branch
// and commit.
func TestDetectGitCheckout(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "infra", "prod"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "infra", "prod", "main.bicep"), []byte("param location string\n"), 0o644))
	commit := gitCheckout(t, repo, "git@ssh.dev.azure.com:v3/exampleorg/platform/infra")

	asset := detectFor(t, filepath.Join(repo, "infra", "prod"), "")
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/bicep/domain/ssh.dev.azure.com/org/v3/repo/infra/path/infra/prod"}, asset.PlatformIds)
	assert.Equal(t, asset.PlatformIds[0], asset.Connections[0].PlatformId)
	assert.Equal(t, "Bicep file v3/infra/infra/prod", asset.Name)
	assert.Equal(t, map[string]string{
		plugin.GitUrlOptionKey:   "https://dev.azure.com/exampleorg/platform/_git/infra",
		plugin.GitBranchLabelKey: "master",
		plugin.GitCommitLabelKey: commit,
	}, asset.Labels)

	// Outside a checkout the path hash stays.
	outside := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(outside, "main.bicep"), []byte("param location string\n"), 0o644))
	plain := detectFor(t, outside, "")
	assert.Contains(t, plain.PlatformIds[0], "//platformid.api.mondoo.app/runtime/bicep/hash/")
	assert.Empty(t, plain.Labels)
}

// Synthetic: a repository a git integration discovered is cloned; the clone's
// branch and commit label the asset.
func TestDetectGitCloneLabels(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(repo, "main.bicep"), []byte("param location string\n"), 0o644))
	commit := gitCheckout(t, repo, "https://github.com/exampleorg/infra.git")

	asset := &inventory.Asset{Connections: []*inventory.Config{{Type: "bicep", Options: map[string]string{
		"ssh-url":  "git@github.com:exampleorg/infra.git",
		"http-url": "file://" + repo,
	}}}}
	conn, err := connection.NewBicepConnection(0, asset, asset.Connections[0])
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, (&Service{}).detect(asset, conn))
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/bicep/domain/github.com/org/exampleorg/repo/infra"}, asset.PlatformIds)
	assert.Equal(t, "master", asset.Labels[plugin.GitBranchLabelKey])
	assert.Equal(t, commit, asset.Labels[plugin.GitCommitLabelKey])
}
