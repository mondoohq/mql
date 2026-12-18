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
// guard in detect() fails the "keeps a caller-supplied name" cases.
func TestDetect_AssetName(t *testing.T) {
	playbook := copyOutOfCheckout(t, "../play/testdata/play_default.yml")
	project := copyOutOfCheckout(t, "../resources/testdata/project")

	t.Run("names an unnamed playbook after its path", func(t *testing.T) {
		asset := connectWithName(t, playbook, "")
		assert.Equal(t, "Ansible Playbook Static Analysis play_default", asset.Name)
	})

	t.Run("keeps a caller-supplied name on a playbook", func(t *testing.T) {
		asset := connectWithName(t, playbook, "test-local")
		assert.Equal(t, "test-local", asset.Name)
		// The name is display only; identity still comes from detection.
		require.Len(t, asset.PlatformIds, 1)
		assert.Contains(t, asset.PlatformIds[0], "//platformid.api.mondoo.app/runtime/ansible/hash/")
		assert.Equal(t, "ansible-playbook", asset.Platform.Name)
	})

	t.Run("keeps a caller-supplied name on a project", func(t *testing.T) {
		asset := connectWithName(t, project, "test-local")
		assert.Equal(t, "test-local", asset.Name)
		assert.Equal(t, "ansible-project", asset.Platform.Name)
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

// A project inside a git checkout is identified by the repository and its
// path in it, and labelled with the repository URL, branch and commit.
func TestDetect_GitCheckout(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.CopyFS(filepath.Join(repo, "deploy", "web"), os.DirFS("../resources/testdata/project")))
	require.NoError(t, os.WriteFile(filepath.Join(repo, "site.yml"), []byte("- hosts: all\n  tasks: []\n"), 0o644))
	commit := gitCheckout(t, repo, "https://ci-token:"+"s3cret@gitlab.example.com/exampleorg/infra.git")

	t.Run("a project in a sub-folder", func(t *testing.T) {
		asset := connectWithName(t, filepath.Join(repo, "deploy", "web"), "")
		assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/ansible/domain/gitlab.example.com/org/exampleorg/repo/infra/path/deploy/web"}, asset.PlatformIds)
		assert.Equal(t, asset.PlatformIds[0], asset.Connections[0].PlatformId)
		assert.Equal(t, "Ansible Project Static Analysis exampleorg/infra/deploy/web", asset.Name)
		assert.Equal(t, map[string]string{
			plugin.GitUrlOptionKey:   "https://gitlab.example.com/exampleorg/infra",
			plugin.GitBranchLabelKey: "master",
			plugin.GitCommitLabelKey: commit,
		}, asset.Labels)
	})

	t.Run("a playbook file", func(t *testing.T) {
		asset := connectWithName(t, filepath.Join(repo, "site.yml"), "")
		assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/ansible/domain/gitlab.example.com/org/exampleorg/repo/infra/path/site.yml"}, asset.PlatformIds)
		assert.Equal(t, "Ansible Playbook Static Analysis exampleorg/infra/site.yml", asset.Name)
	})

	t.Run("a caller-supplied name and labels are kept", func(t *testing.T) {
		resp, err := Init().Connect(&plugin.ConnectReq{Asset: &inventory.Asset{
			Name:        "web",
			Labels:      map[string]string{plugin.GitBranchLabelKey: "release"},
			Connections: []*inventory.Config{{Type: DefaultConnectionType, Options: map[string]string{"path": filepath.Join(repo, "deploy", "web")}}},
		}}, nil)
		require.NoError(t, err)
		assert.Equal(t, "web", resp.Asset.Name)
		assert.Equal(t, "release", resp.Asset.Labels[plugin.GitBranchLabelKey])
		assert.Equal(t, commit, resp.Asset.Labels[plugin.GitCommitLabelKey])
	})
}

// The platform version of a project that is a collection is the version in
// its galaxy.yml.
func TestDetect_CollectionVersion(t *testing.T) {
	project := copyOutOfCheckout(t, "../resources/testdata/project")

	asset := connectWithName(t, project, "")
	assert.Equal(t, "ansible-project", asset.Platform.Name)
	assert.Equal(t, "1.0.0", asset.Platform.Version)

	require.NoError(t, os.Remove(filepath.Join(project, "galaxy.yml")))
	asset = connectWithName(t, project, "")
	assert.Equal(t, "", asset.Platform.Version, "a project that is not a collection has no version")

	playbook := copyOutOfCheckout(t, "../play/testdata/play_default.yml")
	asset = connectWithName(t, playbook, "")
	assert.Equal(t, "", asset.Platform.Version)
}
