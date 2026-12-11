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
)

func connectWithName(t *testing.T, path, name string) *inventory.Asset {
	t.Helper()
	resp, err := Init().Connect(&plugin.ConnectReq{
		Asset: &inventory.Asset{
			Name: name,
			Connections: []*inventory.Config{
				{Type: DefaultConnectionType, Options: map[string]string{"path": path}},
			},
		},
	}, nil)
	require.NoError(t, err)
	return resp.Asset
}

// A caller who passed --asset-name has already named the asset; detection runs
// afterwards and must leave that name alone. Dropping the `asset.Name == ""`
// guard in detect() fails the "keeps a caller-supplied name" case.
func TestDetect_AssetName(t *testing.T) {
	path := copyOutOfCheckout(t, "../testdata/cloudformation.json")

	t.Run("names an unnamed asset after its path", func(t *testing.T) {
		asset := connectWithName(t, path, "")
		assert.Equal(t, "CloudFormation template cloudformation", asset.Name)
	})

	t.Run("keeps a caller-supplied name", func(t *testing.T) {
		asset := connectWithName(t, path, "test-local")
		assert.Equal(t, "test-local", asset.Name)
		// The name is display only; identity still comes from detection.
		require.Len(t, asset.PlatformIds, 1)
		assert.Contains(t, asset.PlatformIds[0], "//platformid.api.mondoo.app/runtime/cloudformation/hash/")
		assert.Equal(t, "cloudformation", asset.Platform.Name)
	})
}

// copyOutOfCheckout copies src, a file or a directory, into a new temporary
// directory and returns the copy's path. The fixtures sit inside this
// repository's own checkout, where detect() would identify them by the
// repository instead of by their path.
func copyOutOfCheckout(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), filepath.Base(src))
	fi, err := os.Stat(src)
	require.NoError(t, err)
	if fi.IsDir() {
		require.NoError(t, os.CopyFS(dst, os.DirFS(src)))
		return dst
	}
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(dst, data, 0o644))
	return dst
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

// A template inside a git checkout is identified by the repository and its
// path in it, the identity a git integration gives the same template.
func TestDetect_GitCheckout(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(repo, "stacks"), 0o755))
	data, err := os.ReadFile("../testdata/cloudformation.yaml")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(repo, "stacks", "network.yaml"), data, 0o644))
	commit := gitCheckout(t, repo, "git@github.com:exampleorg/infra.git")

	asset := connectWithName(t, filepath.Join(repo, "stacks", "network.yaml"), "")
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/cloudformation/domain/github.com/org/exampleorg/repo/infra/path/stacks/network.yaml"}, asset.PlatformIds)
	assert.Equal(t, asset.PlatformIds[0], asset.Connections[0].PlatformId)
	assert.Equal(t, "CloudFormation template exampleorg/infra/stacks/network.yaml", asset.Name)
	assert.Equal(t, map[string]string{
		plugin.GitUrlOptionKey:   "https://github.com/exampleorg/infra",
		plugin.GitBranchLabelKey: "master",
		plugin.GitCommitLabelKey: commit,
	}, asset.Labels)

	// The same template discovered by a git integration and cloned.
	resp, err := Init().Connect(&plugin.ConnectReq{Asset: &inventory.Asset{
		Connections: []*inventory.Config{{Type: DefaultConnectionType, Options: map[string]string{
			"ssh-url":  "git@github.com:exampleorg/infra.git",
			"http-url": "file://" + repo,
			"path":     "stacks/network.yaml",
		}}},
	}}, nil)
	require.NoError(t, err)
	assert.Equal(t, asset.PlatformIds, resp.Asset.PlatformIds, "a checkout and a clone of one repository are one asset")
	assert.Equal(t, "master", resp.Asset.Labels[plugin.GitBranchLabelKey])
	assert.Equal(t, commit, resp.Asset.Labels[plugin.GitCommitLabelKey])
}
