// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package docker

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/local"
)

func TestNewDockerfileConnection(t *testing.T) {
	t.Run("without path", func(t *testing.T) {
		conf := &inventory.Config{}
		asset := &inventory.Asset{}
		local := local.NewConnection(0, conf, asset)
		subject, err := NewDockerfileConnection(0,
			conf,
			asset,
			local,
			[]string{})
		require.Nil(t, subject)
		require.NotNil(t, err)
		require.Equal(t, "please specify a target path for the dockerfile connection", err.Error())
	})

	t.Run("valid path not exist", func(t *testing.T) {
		conf := &inventory.Config{
			Path: "Dockerfile",
		}
		asset := &inventory.Asset{}
		local := local.NewConnection(0, conf, asset)
		subject, err := NewDockerfileConnection(0,
			conf,
			asset,
			local,
			[]string{})
		require.Nil(t, subject)
		require.NotNil(t, err)
		require.Contains(t, err.Error(), "no such file or directory")
	})
	t.Run("valid path that exist", func(t *testing.T) {
		dockerfile, err := os.CreateTemp("", "Dockerfile")
		require.Nil(t, err)
		defer os.Remove(dockerfile.Name())
		_, err = dockerfile.WriteString("FROM debian:stable")
		require.Nil(t, err)
		conf := &inventory.Config{
			Path: dockerfile.Name(),
		}
		asset := &inventory.Asset{Connections: []*inventory.Config{{}}}
		local := local.NewConnection(0, conf, asset)
		subject, err := NewDockerfileConnection(0,
			conf,
			asset,
			local,
			[]string{})
		require.Nil(t, err)
		require.NotNil(t, subject)
		require.Equal(t, dockerfile.Name(), subject.FileAbsSrc)

		// The platform of the asset, as the static descriptor
		// (shared.DockerfilePlatform) gives it.
		require.Equal(t, "dockerfile", asset.Platform.Name)
		require.Equal(t, "Dockerfile", asset.Platform.Title)
		require.Equal(t, []string{"docker"}, asset.Platform.Family)
		require.Equal(t, "code", asset.Platform.Kind)
		require.Equal(t, "docker", asset.Platform.Runtime)
		require.Equal(t, []string{"iac", "dockerfile"}, asset.Platform.TechnologyUrlSegments)
	})
}

// A Dockerfile in a git checkout names the repository, branch and commit it
// came from. Its platform ID and name stay those of the file path.
func TestNewDockerfileConnectionGitLabels(t *testing.T) {
	connect := func(path string, labels map[string]string) *inventory.Asset {
		conf := &inventory.Config{Path: path}
		asset := &inventory.Asset{Connections: []*inventory.Config{conf}, Labels: labels}
		_, err := NewDockerfileConnection(0, conf, asset, local.NewConnection(0, conf, asset), []string{})
		require.NoError(t, err)
		return asset
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "app", "Dockerfile")
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o755))
	require.NoError(t, os.WriteFile(path, []byte("FROM debian:stable\n"), 0o600))
	outside := connect(path, nil)
	require.Empty(t, outside.Labels, "a file outside a checkout has no source labels")

	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	_, err = repo.CreateRemote(&config.RemoteConfig{Name: git.DefaultRemoteName, URLs: []string{"https://user:example-token@github.com/exampleorg/app.git"}})
	require.NoError(t, err)
	wt, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, wt.AddWithOptions(&git.AddOptions{All: true}))
	commit, err := wt.Commit("seed", &git.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Unix(0, 0)}})
	require.NoError(t, err)

	inside := connect(path, nil)
	require.Equal(t, map[string]string{
		plugin.GitUrlOptionKey:   "https://github.com/exampleorg/app",
		plugin.GitBranchLabelKey: "master",
		plugin.GitCommitLabelKey: commit.String(),
	}, inside.Labels)
	require.Equal(t, outside.PlatformIds, inside.PlatformIds, "the checkout does not change the identity")
	require.Contains(t, inside.PlatformIds[0], "/dockerfile/hash/")
	require.Equal(t, outside.Name, inside.Name)

	labelled := connect(path, map[string]string{plugin.GitBranchLabelKey: "release"})
	require.Equal(t, "release", labelled.Labels[plugin.GitBranchLabelKey], "a label the asset already has is kept")
}
