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
	"go.mondoo.com/mql/providers/terraform/connection"
	"go.mondoo.com/mql/utils/urlx"
)

func TestDetectNameFromFile_Directory(t *testing.T) {
	name := parseNameFromPath("./testdata/nested")
	assert.Equal(t, "directory nested", name)
}

func TestDetectNameFromFile_File(t *testing.T) {
	name := parseNameFromPath("./testdata/nested/terraform.tfstate")
	assert.Equal(t, "terraform", name)
}

func TestDetectNameFromSsh(t *testing.T) {
	url := "git@gitlab.com:exampleorg/example-gitlab.git"
	domain, org, repo, err := urlx.ParseGitSshUrl(url)
	require.NoError(t, err)
	assert.Equal(t, "gitlab.com", domain)
	assert.Equal(t, "exampleorg", org)
	assert.Equal(t, "example-gitlab", repo)
}

func TestDetectNameFromSsh_GitlabSubgroups(t *testing.T) {
	url := "git@gitlab.example.com:exampleorg/group/example-gitlab.git"
	domain, org, repo, err := urlx.ParseGitSshUrl(url)
	require.NoError(t, err)
	assert.Equal(t, "gitlab.example.com", domain)
	assert.Equal(t, "exampleorg", org)
	assert.Equal(t, "example-gitlab", repo)
}

// A caller who passed --asset-name has already named the asset; detection runs
// afterwards and must leave that name alone. Dropping either `asset.Name == ""`
// guard in detect() fails the "keeps a caller-supplied name" cases.
func TestDetect_AssetName(t *testing.T) {
	// The plan file is copied out of this repository's checkout: inside it,
	// detect() would name the asset after the repository (see
	// TestDetect_GitIdentityForEveryPathConnection), and these cases are about
	// the path-based name.
	pathConn := func() *inventory.Config {
		plan, err := os.ReadFile("./testdata/tfplan/plan_gcp_simple.json")
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "plan_gcp_simple.json")
		require.NoError(t, os.WriteFile(path, plan, 0o644))
		return &inventory.Config{
			Type:    PlanConnectionType,
			Options: map[string]string{"path": path},
		}
	}
	gitConn := func() *inventory.Config {
		return &inventory.Config{
			Type:    HclConnectionType,
			Options: map[string]string{"ssh-url": "git@gitlab.com:exampleorg/example-gitlab.git"},
		}
	}

	t.Run("names an unnamed path asset after its platform", func(t *testing.T) {
		asset := &inventory.Asset{Connections: []*inventory.Config{pathConn()}}
		require.NoError(t, (&Service{}).detect(asset, nil))
		assert.Equal(t, "Terraform Plan plan_gcp_simple", asset.Name)
	})

	t.Run("keeps a caller-supplied name on a path asset", func(t *testing.T) {
		asset := &inventory.Asset{Name: "test-local", Connections: []*inventory.Config{pathConn()}}
		require.NoError(t, (&Service{}).detect(asset, nil))
		assert.Equal(t, "test-local", asset.Name)
		// The name is display only; identity still comes from detection.
		assert.Len(t, asset.PlatformIds, 1)
		assert.Equal(t, "terraform-plan", asset.Platform.Name)
	})

	t.Run("names an unnamed git asset after its repository", func(t *testing.T) {
		asset := &inventory.Asset{Connections: []*inventory.Config{gitConn()}}
		require.NoError(t, (&Service{}).detect(asset, nil))
		assert.Equal(t, "Terraform HCL exampleorg/example-gitlab", asset.Name)
	})

	t.Run("keeps a caller-supplied name on a git asset", func(t *testing.T) {
		asset := &inventory.Asset{Name: "test-local", Connections: []*inventory.Config{gitConn()}}
		require.NoError(t, (&Service{}).detect(asset, nil))
		assert.Equal(t, "test-local", asset.Name)
	})
}

// A parent provider that discovers repositories presets each child's Name and
// PlatformIds before the Terraform provider sees it. detect() must keep both:
// an Azure DevOps ssh URL does not carry the organization where
// ParseGitSshUrl looks for it, so the derived id cannot tell two same-named
// repositories in different organizations apart.
func TestDetect_KeepsAPresetChildIdentity(t *testing.T) {
	newChild := func(org string) *inventory.Asset {
		const project, repo = "scan-test", "ado-scan-test-iac"
		return &inventory.Asset{
			Name: project + "/" + repo,
			PlatformIds: []string{
				"//platformid.api.mondoo.app/runtime/terraform/domain/dev.azure.com/org/" + org + "/project/" + project + "/repo/" + repo,
			},
			Connections: []*inventory.Config{{
				Type: HclConnectionType,
				Options: map[string]string{
					"ssh-url":  "git@ssh.dev.azure.com:v3/" + org + "/" + project + "/" + repo,
					"http-url": "https://dev.azure.com/" + org + "/" + project + "/_git/" + repo,
				},
			}},
		}
	}

	var ids []string
	for _, org := range []string{"fabrikam-fixture-org", "fabrikam-other-fixture-org"} {
		child := newChild(org)
		preset := child.PlatformIds[0]

		require.NoError(t, (&Service{}).detect(child, nil))

		assert.Equal(t, "scan-test/ado-scan-test-iac", child.Name, "a preset name is kept")
		assert.Equal(t, []string{preset}, child.PlatformIds, "a preset platform id is kept, not replaced by the derived one")
		assert.Equal(t, preset, child.Connections[0].PlatformId)
		assert.Equal(t, "terraform-hcl", child.Platform.Name, "detection still fills in the platform")
		ids = append(ids, child.PlatformIds[0])
	}
	assert.NotEqual(t, ids[0], ids[1], "same-named repositories in two organizations stay distinct")
}

// initCheckout creates a git repository at dir with the given origin URL, the
// sub-folders a scan would target, and one commit. It returns the commit hash.
func initCheckout(t *testing.T, dir, origin string, subdirs ...string) string {
	t.Helper()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	if origin != "" {
		_, err = repo.CreateRemote(&config.RemoteConfig{Name: git.DefaultRemoteName, URLs: []string{origin}})
		require.NoError(t, err)
	}
	for _, sub := range subdirs {
		require.NoError(t, os.MkdirAll(filepath.Join(dir, sub), 0o755))
	}
	require.NoError(t, os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(".terraform\n"), 0o644))
	wt, err := repo.Worktree()
	require.NoError(t, err)
	_, err = wt.Add(".gitignore")
	require.NoError(t, err)
	hash, err := wt.Commit("seed", &git.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Unix(0, 0)}})
	require.NoError(t, err)
	return hash.String()
}

// The bug this guards against: a CI template that checks every repository out
// into the same folder and scans its prod/ directory. With the path hash
// alone, both repositories below were one asset.
func TestDetect_TwoRepositoriesInOneWorkspace(t *testing.T) {
	workspace := t.TempDir()
	var ids, names []string
	for _, remote := range []string{"https://github.com/exampleorg/repo-a.git", "https://github.com/exampleorg/repo-b.git"} {
		require.NoError(t, os.RemoveAll(workspace))
		initCheckout(t, workspace, remote, "prod")

		asset := &inventory.Asset{Connections: []*inventory.Config{{
			Type:    HclConnectionType,
			Options: map[string]string{"path": filepath.Join(workspace, "prod")},
		}}}
		require.NoError(t, (&Service{}).detect(asset, nil))
		require.Len(t, asset.PlatformIds, 1)
		ids = append(ids, asset.PlatformIds[0])
		names = append(names, asset.Name)
		assert.Equal(t, asset.PlatformIds[0], asset.Connections[0].PlatformId)
	}
	assert.NotEqual(t, ids[0], ids[1], "the same workspace path holding two repositories is two assets")
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/terraform/domain/github.com/org/exampleorg/repo/repo-a/path/prod", ids[0])
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/terraform/domain/github.com/org/exampleorg/repo/repo-b/path/prod", ids[1])
	assert.Equal(t, []string{"Terraform HCL exampleorg/repo-a/prod", "Terraform HCL exampleorg/repo-b/prod"}, names)
}

// Every connection that scans by path, an HCL directory, a plan file or a
// state file, goes through the same branch of detect(), so all of them carry
// the repository identity and the commit inside a checkout.
func TestDetect_GitIdentityForEveryPathConnection(t *testing.T) {
	dir := t.TempDir()
	commit := initCheckout(t, dir, "git@github.com:exampleorg/example-repo.git", "prod", "plans", "state")
	require.NoError(t, os.WriteFile(filepath.Join(dir, "plans", "prod.json"), []byte("{}"), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "state", "prod.tfstate"), []byte("{}"), 0o644))

	tests := []struct {
		connType, path, id, name string
	}{
		{HclConnectionType, "prod", "/path/prod", "Terraform HCL exampleorg/example-repo/prod"},
		{PlanConnectionType, "plans/prod.json", "/path/plans/prod.json", "Terraform Plan exampleorg/example-repo/plans/prod.json"},
		{StateConnectionType, "state/prod.tfstate", "/path/state/prod.tfstate", "Terraform State exampleorg/example-repo/state/prod.tfstate"},
	}
	for _, tc := range tests {
		t.Run(tc.connType, func(t *testing.T) {
			asset := &inventory.Asset{Connections: []*inventory.Config{{
				Type:    tc.connType,
				Options: map[string]string{"path": filepath.Join(dir, filepath.FromSlash(tc.path))},
			}}}
			require.NoError(t, (&Service{}).detect(asset, nil))
			require.Len(t, asset.PlatformIds, 1)
			assert.Equal(t, "//platformid.api.mondoo.app/runtime/terraform/domain/github.com/org/exampleorg/repo/example-repo"+tc.id, asset.PlatformIds[0])
			assert.Equal(t, tc.name, asset.Name)
			assert.Equal(t, map[string]string{
				plugin.GitUrlOptionKey:   "https://github.com/exampleorg/example-repo",
				plugin.GitBranchLabelKey: "master",
				plugin.GitCommitLabelKey: commit,
			}, asset.Labels)
		})
	}
}

// A checkout without a remote names no repository, so the asset keeps the
// path hash, but the commit is still known.
func TestDetect_CheckoutWithoutRemoteKeepsHash(t *testing.T) {
	dir := t.TempDir()
	initCheckout(t, dir, "", "prod")
	asset := &inventory.Asset{
		Labels: map[string]string{plugin.GitCommitLabelKey: "set-by-ci"},
		Connections: []*inventory.Config{{
			Type:    HclConnectionType,
			Options: map[string]string{"path": filepath.Join(dir, "prod")},
		}},
	}
	require.NoError(t, (&Service{}).detect(asset, nil))
	require.Len(t, asset.PlatformIds, 1)
	assert.Contains(t, asset.PlatformIds[0], "//platformid.api.mondoo.app/runtime/terraform/hash/")
	assert.Equal(t, "Terraform HCL directory prod", asset.Name)
	assert.Equal(t, map[string]string{plugin.GitBranchLabelKey: "master", plugin.GitCommitLabelKey: "set-by-ci"}, asset.Labels, "a label the caller set is kept")
}

func TestDetect_PathOutsideGitKeepsHash(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.MkdirAll(filepath.Join(dir, "prod"), 0o755))
	asset := &inventory.Asset{Connections: []*inventory.Config{{
		Type:    HclConnectionType,
		Options: map[string]string{"path": filepath.Join(dir, "prod")},
	}}}
	require.NoError(t, (&Service{}).detect(asset, nil))
	require.Len(t, asset.PlatformIds, 1)
	assert.Contains(t, asset.PlatformIds[0], "//platformid.api.mondoo.app/runtime/terraform/hash/")
	assert.Equal(t, "Terraform HCL directory prod", asset.Name)
	assert.Empty(t, asset.Labels)
}

// A repository a git integration discovered is cloned; the clone's branch and
// commit label the asset.
func TestDetect_GitCloneLabels(t *testing.T) {
	url := gitRepo(t, map[string]string{"main.tf": "resource \"aws_s3_bucket\" \"b\" {}\n"})
	srv := &Service{Service: plugin.NewService()}
	res, err := srv.Connect(&plugin.ConnectReq{Asset: &inventory.Asset{
		Connections: []*inventory.Config{{
			Type: HclGitConnectionType,
			Options: map[string]string{
				"ssh-url":  "git@github.com:exampleorg/example-repo.git",
				"http-url": url,
			},
		}},
	}}, nil)
	require.NoError(t, err)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/terraform/domain/github.com/org/exampleorg/repo/example-repo", res.Asset.PlatformIds[0])
	assert.Equal(t, url, res.Asset.Labels[plugin.GitUrlOptionKey])
	assert.Equal(t, "master", res.Asset.Labels[plugin.GitBranchLabelKey])
	assert.Len(t, res.Asset.Labels[plugin.GitCommitLabelKey], 40)
}

// The platform version of a plan or state asset is the Terraform or OpenTofu
// version that wrote the file.
func TestDetect_PlatformVersion(t *testing.T) {
	tests := []struct {
		name, connType, dialect, fixture, platform, version string
	}{
		// Measured: terraform plan, apply, show -json, Terraform v1.17.3, 2026-12-10.
		{"terraform plan", PlanConnectionType, "terraform", "terraform-plan.json", "terraform-plan", "1.17.3"},
		{"terraform state", StateConnectionType, "terraform", "terraform-state.json", "terraform-state", "1.17.3"},
		// Measured: tofu plan, apply, show -json, OpenTofu v1.13.11, 2026-12-10.
		{"opentofu plan", PlanConnectionType, "opentofu", "opentofu-plan.json", "opentofu-plan", "1.13.11"},
		{"opentofu state", StateConnectionType, "opentofu", "opentofu-state.json", "opentofu-state", "1.13.11"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			asset := &inventory.Asset{Connections: []*inventory.Config{{
				Type: tc.connType,
				Options: map[string]string{
					"path":                   filepath.Join("testdata", "writer-version", tc.fixture),
					connection.OptionDialect: tc.dialect,
				},
			}}}
			var conn *connection.Connection
			var err error
			if tc.connType == PlanConnectionType {
				conn, err = connection.NewPlanConnection(1, asset)
			} else {
				conn, err = connection.NewStateConnection(1, asset)
			}
			require.NoError(t, err)
			require.NoError(t, (&Service{}).detect(asset, conn))
			assert.Equal(t, tc.platform, asset.Platform.Name)
			assert.Equal(t, tc.version, asset.Platform.Version)
		})
	}

	// Measured: raw state files written by Terraform v1.17.3 and OpenTofu
	// v1.13.14, 2026-12-29. The tool is detected from the content.
	for _, tc := range []struct{ dir, platform, version string }{
		{"terraform", "terraform-state", "1.17.3"},
		{"opentofu", "opentofu-state", "1.13.14"},
	} {
		t.Run("raw state "+tc.dir, func(t *testing.T) {
			asset := &inventory.Asset{Connections: []*inventory.Config{{
				Type:    StateConnectionType,
				Options: map[string]string{"path": filepath.Join("..", "connection", "testdata", "rawstate", tc.dir, "apply1.tfstate")},
			}}}
			conn, err := connection.NewStateConnection(1, asset)
			require.NoError(t, err)
			require.NoError(t, (&Service{}).detect(asset, conn))
			assert.Equal(t, tc.platform, asset.Platform.Name)
			assert.Equal(t, tc.version, asset.Platform.Version)
		})
	}

	t.Run("HCL has no version", func(t *testing.T) {
		asset := &inventory.Asset{Connections: []*inventory.Config{{
			Type:    HclConnectionType,
			Options: map[string]string{"path": "testdata/terraform"},
		}}}
		conn, err := connection.NewHclConnection(1, asset)
		require.NoError(t, err)
		require.NoError(t, (&Service{}).detect(asset, conn))
		assert.Equal(t, "", asset.Platform.Version)
	})
}
