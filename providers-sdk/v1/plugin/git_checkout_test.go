// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package plugin

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	inventory "go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/utils/urlx"
)

// newCheckout creates a git repository at dir with the given origin URL (none
// when empty) and the sub-folders a scan would target. With commit set it
// commits one file on the "main" branch and returns the commit hash.
func newCheckout(t *testing.T, dir, origin string, commit bool, subdirs ...string) (*git.Repository, string) {
	t.Helper()
	repo, err := git.PlainInitWithOptions(dir, &git.PlainInitOptions{
		InitOptions: git.InitOptions{DefaultBranch: plumbing.NewBranchReferenceName("main")},
	})
	require.NoError(t, err)
	if origin != "" {
		_, err = repo.CreateRemote(&config.RemoteConfig{Name: git.DefaultRemoteName, URLs: []string{origin}})
		require.NoError(t, err)
	}
	for _, sub := range subdirs {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0o755))
	}
	if !commit {
		return repo, ""
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, "README.md"), []byte("x"), 0o644))
	wt, err := repo.Worktree()
	require.NoError(t, err)
	_, err = wt.Add("README.md")
	require.NoError(t, err)
	hash, err := wt.Commit("init", &git.CommitOptions{Author: &object.Signature{Name: "t", Email: "t@example.com", When: time.Unix(0, 0)}})
	require.NoError(t, err)
	return repo, hash.String()
}

func TestReadGitCheckout(t *testing.T) {
	t.Run("a sub-folder on a branch", func(t *testing.T) {
		dir := t.TempDir()
		_, commit := newCheckout(t, dir, "git@github.com:exampleorg/example-repo.git", true, "deploy/prod")

		gc, ok := ReadGitCheckout(filepath.Join(dir, "deploy", "prod"))
		require.True(t, ok)
		assert.Equal(t, GitCheckout{
			Host: "github.com", Org: "exampleorg", Repo: "example-repo",
			RelPath: "deploy/prod",
			Branch:  "main",
			Commit:  commit,
			HTTPURL: "https://github.com/exampleorg/example-repo",
		}, gc)
		assert.Equal(t, "//platformid.api.mondoo.app/runtime/helm/domain/github.com/org/exampleorg/repo/example-repo/path/deploy/prod", gc.PlatformID("helm"))
		assert.Equal(t, "exampleorg/example-repo/deploy/prod", gc.Name())
	})

	t.Run("the repository root has no path segment", func(t *testing.T) {
		dir := t.TempDir()
		newCheckout(t, dir, "https://github.com/exampleorg/example-repo.git", true)

		gc, ok := ReadGitCheckout(dir)
		require.True(t, ok)
		assert.Equal(t, "", gc.RelPath)
		assert.Equal(t, "//platformid.api.mondoo.app/runtime/terraform/domain/github.com/org/exampleorg/repo/example-repo", gc.PlatformID("terraform"))
		assert.Equal(t, "exampleorg/example-repo", gc.Name())
	})

	t.Run("a relative path is resolved against the working directory", func(t *testing.T) {
		dir := t.TempDir()
		newCheckout(t, dir, "https://github.com/exampleorg/example-repo.git", false, "prod")
		t.Chdir(dir)

		gc, ok := ReadGitCheckout("prod")
		require.True(t, ok)
		assert.Equal(t, "prod", gc.RelPath)
	})

	// go-git reports the worktree root with symlinks resolved. Reached
	// through a symlink (macOS /tmp is one to /private/tmp), the scanned path
	// used to land outside that root and fall back to the path hash.
	t.Run("a checkout reached through a symlink", func(t *testing.T) {
		base := t.TempDir()
		real := filepath.Join(base, "real")
		require.NoError(t, os.MkdirAll(real, 0o755))
		newCheckout(t, real, "https://github.com/exampleorg/example-repo.git", false, "prod")
		link := filepath.Join(base, "link")
		require.NoError(t, os.Symlink(real, link))

		gc, ok := ReadGitCheckout(filepath.Join(link, "prod"))
		require.True(t, ok)
		assert.Equal(t, "prod", gc.RelPath)
		assert.True(t, gc.HasRepository())
	})

	t.Run("a file is identified by its path in the repository", func(t *testing.T) {
		dir := t.TempDir()
		newCheckout(t, dir, "https://github.com/exampleorg/example-repo.git", false, "plans")
		plan := filepath.Join(dir, "plans", "prod.json")
		require.NoError(t, os.WriteFile(plan, []byte("{}"), 0o644))

		gc, ok := ReadGitCheckout(plan)
		require.True(t, ok)
		assert.Equal(t, "plans/prod.json", gc.RelPath)
	})

	t.Run("a detached HEAD has a commit and no branch", func(t *testing.T) {
		dir := t.TempDir()
		repo, commit := newCheckout(t, dir, "https://github.com/exampleorg/example-repo.git", true)
		wt, err := repo.Worktree()
		require.NoError(t, err)
		require.NoError(t, wt.Checkout(&git.CheckoutOptions{Hash: plumbing.NewHash(commit)}))

		gc, ok := ReadGitCheckout(dir)
		require.True(t, ok)
		assert.Equal(t, "", gc.Branch)
		assert.Equal(t, commit, gc.Commit)
	})

	t.Run("a branch without commits has a name and no commit", func(t *testing.T) {
		dir := t.TempDir()
		newCheckout(t, dir, "https://github.com/exampleorg/example-repo.git", false)

		gc, ok := ReadGitCheckout(dir)
		require.True(t, ok)
		assert.Equal(t, "main", gc.Branch)
		assert.Equal(t, "", gc.Commit)
	})

	t.Run("credentials in the remote never reach the URL", func(t *testing.T) {
		dir := t.TempDir()
		newCheckout(t, dir, "https://gitlab-ci-token:"+"s3cret-token@gitlab.example.com/exampleorg/group/example-repo.git", true)

		gc, ok := ReadGitCheckout(dir)
		require.True(t, ok)
		assert.Equal(t, "https://gitlab.example.com/exampleorg/group/example-repo", gc.HTTPURL)
		assert.NotContains(t, gc.HTTPURL, "s3cret-token")
		assert.NotContains(t, gc.HTTPURL, "gitlab-ci-token")
		assert.Equal(t, "example-repo", gc.Repo)
	})

	t.Run("a checkout without a remote has a commit and no repository", func(t *testing.T) {
		dir := t.TempDir()
		_, commit := newCheckout(t, dir, "", true, "prod")

		gc, ok := ReadGitCheckout(filepath.Join(dir, "prod"))
		require.True(t, ok)
		assert.False(t, gc.HasRepository())
		assert.Equal(t, "", gc.HTTPURL)
		assert.Equal(t, "main", gc.Branch)
		assert.Equal(t, commit, gc.Commit)
	})

	t.Run("a local-path remote names no repository", func(t *testing.T) {
		dir := t.TempDir()
		newCheckout(t, dir, "/srv/git/example-repo.git", false)

		gc, ok := ReadGitCheckout(dir)
		require.True(t, ok)
		assert.False(t, gc.HasRepository())
		assert.Equal(t, "", gc.HTTPURL)
	})

	t.Run("a path outside any checkout", func(t *testing.T) {
		dir := t.TempDir()
		require.NoError(t, os.MkdirAll(filepath.Join(dir, "prod"), 0o755))

		_, ok := ReadGitCheckout(filepath.Join(dir, "prod"))
		assert.False(t, ok)
	})

	// A remote chart reference such as oci://registry/chart reads as a
	// relative path that does not exist; it must not pick up the repository
	// around the working directory.
	t.Run("a path that does not exist inside a checkout", func(t *testing.T) {
		dir := t.TempDir()
		newCheckout(t, dir, "https://github.com/exampleorg/example-repo.git", true)
		t.Chdir(dir)

		_, ok := ReadGitCheckout("oci://ghcr.io/exampleorg/chart")
		assert.False(t, ok)
	})
}

func TestGitCheckoutSetLabels(t *testing.T) {
	gc := GitCheckout{HTTPURL: "https://github.com/exampleorg/example-repo", Branch: "main", Commit: "0123456789abcdef0123456789abcdef01234567"}

	t.Run("labels an asset without labels", func(t *testing.T) {
		asset := &inventory.Asset{}
		gc.SetLabels(asset)
		assert.Equal(t, map[string]string{
			"git-http-url": "https://github.com/exampleorg/example-repo",
			"git-branch":   "main",
			"git-commit":   "0123456789abcdef0123456789abcdef01234567",
		}, asset.Labels)
	})

	t.Run("keeps labels the caller set", func(t *testing.T) {
		asset := &inventory.Asset{Labels: map[string]string{"git-branch": "refs/pull/7/merge", "team": "platform"}}
		gc.SetLabels(asset)
		assert.Equal(t, "refs/pull/7/merge", asset.Labels["git-branch"])
		assert.Equal(t, "platform", asset.Labels["team"])
		assert.Equal(t, "0123456789abcdef0123456789abcdef01234567", asset.Labels["git-commit"])
	})

	t.Run("writes no label for an unknown value", func(t *testing.T) {
		asset := &inventory.Asset{}
		GitCheckout{Commit: "0123456789abcdef0123456789abcdef01234567"}.SetLabels(asset)
		assert.Equal(t, map[string]string{"git-commit": "0123456789abcdef0123456789abcdef01234567"}, asset.Labels)

		empty := &inventory.Asset{}
		GitCheckout{}.SetLabels(empty)
		assert.Nil(t, empty.Labels)
	})
}

func TestParseGitRemote(t *testing.T) {
	tests := []struct {
		url               string
		domain, org, repo string
	}{
		{"https://github.com/exampleorg/example-repo.git", "github.com", "exampleorg", "example-repo"},
		{"https://github.com/exampleorg/example-repo", "github.com", "exampleorg", "example-repo"},
		{"https://github.com/exampleorg/example-repo.git/", "github.com", "exampleorg", "example-repo"},
		// a CI token in the URL is not part of the identity
		{"https://gitlab-ci-token:" + "s3cret@gitlab.example.com/exampleorg/example-repo.git", "gitlab.example.com", "exampleorg", "example-repo"},
		{"ssh://git@github.com:22/exampleorg/example-repo.git", "github.com", "exampleorg", "example-repo"},
		{"git://github.com/exampleorg/example-repo.git", "github.com", "exampleorg", "example-repo"},
		{"git@github.com:exampleorg/example-repo.git", "github.com", "exampleorg", "example-repo"},
		// middle segments are cut the way the ssh-url option cuts them
		{"https://gitlab.example.com/exampleorg/group/example-repo.git", "gitlab.example.com", "exampleorg", "example-repo"},
		{"git@gitlab.example.com:exampleorg/group/example-repo.git", "gitlab.example.com", "exampleorg", "example-repo"},
		{"https://dev.azure.com/exampleorg/project/_git/example-repo", "dev.azure.com", "exampleorg", "example-repo"},
	}
	for _, tc := range tests {
		t.Run(tc.url, func(t *testing.T) {
			domain, org, repo, err := ParseGitRemote(tc.url)
			require.NoError(t, err)
			assert.Equal(t, tc.domain, domain)
			assert.Equal(t, tc.org, org)
			assert.Equal(t, tc.repo, repo)
		})
	}

	// One repository, one identity, however its remote is spelled: the
	// scp-like form goes through urlx.ParseGitSshUrl, which the ssh-url
	// option is read with, and the URL forms must agree with it.
	t.Run("agrees with ParseGitSshUrl", func(t *testing.T) {
		sshDomain, sshOrg, sshRepo, err := urlx.ParseGitSshUrl("git@gitlab.example.com:exampleorg/group/example-repo.git")
		require.NoError(t, err)
		for _, spelled := range []string{
			"git@gitlab.example.com:exampleorg/group/example-repo.git",
			"https://gitlab.example.com/exampleorg/group/example-repo.git",
			"ssh://git@gitlab.example.com/exampleorg/group/example-repo.git",
		} {
			domain, org, repo, err := ParseGitRemote(spelled)
			require.NoError(t, err, spelled)
			assert.Equal(t, []string{sshDomain, sshOrg, sshRepo}, []string{domain, org, repo}, spelled)
		}
	})

	for _, bad := range []string{"", "github.com", "/srv/git/example-repo.git", "https://github.com/", "https://github.com/onlyorg", "git@github.com:example-repo.git"} {
		t.Run("rejects "+bad, func(t *testing.T) {
			_, _, _, err := ParseGitRemote(bad)
			assert.Error(t, err)
		})
	}
}

func TestGitRemoteHTTPURL(t *testing.T) {
	tests := []struct{ remote, want string }{
		{"https://github.com/exampleorg/example-repo.git", "https://github.com/exampleorg/example-repo"},
		{"git@github.com:exampleorg/example-repo.git", "https://github.com/exampleorg/example-repo"},
		{"ssh://git@gitlab.example.com:2222/exampleorg/group/example-repo.git", "https://gitlab.example.com/exampleorg/group/example-repo"},
		{"git://github.com/exampleorg/example-repo.git", "https://github.com/exampleorg/example-repo"},
		{"http://git.internal:8080/exampleorg/example-repo.git", "http://git.internal:8080/exampleorg/example-repo"},
		{"https://x-access-token:" + "ghs_abc123@github.com/exampleorg/example-repo.git", "https://github.com/exampleorg/example-repo"},
		{"https://" + "onlytoken@github.com/exampleorg/example-repo", "https://github.com/exampleorg/example-repo"},
		{"https://github.com/exampleorg/example-repo.git?token=abc", "https://github.com/exampleorg/example-repo"},
		{"https://dev.azure.com/exampleorg/my%20project/_git/infra", "https://dev.azure.com/exampleorg/my%20project/_git/infra"},
		{"git@ssh.dev.azure.com:v3/exampleorg/project/infra", "https://dev.azure.com/exampleorg/project/_git/infra"},
		{"/srv/git/example-repo.git", ""},
		{"file:///srv/git/example-repo.git", ""},
		{"https://github.com/", ""},
	}
	for _, tc := range tests {
		t.Run(tc.remote, func(t *testing.T) {
			assert.Equal(t, tc.want, GitRemoteHTTPURL(tc.remote))
		})
	}
}
