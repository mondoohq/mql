// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/inventory/repoid"
)

func TestInstanceAddress(t *testing.T) {
	// Synthetic: base URLs as a user passes them to --url. The address is read
	// off the client's BaseURL, the same way discovery reads it, so the
	// "api/v4/" the client appends is part of what has to be dropped.
	tests := []struct {
		url  string
		want string
	}{
		{"", "gitlab.com"},
		{"https://gitlab.example.com", "gitlab.example.com"},
		{"https://gitlab.example.com/", "gitlab.example.com"},
		{"https://GitLab.Example.com/api/v4/", "gitlab.example.com"},
		{"https://gitlab.example.com:8443", "gitlab.example.com:8443"},
		{"https://example.com/gitlab", "example.com/gitlab"},
		{"https://example.com/gitlab/api/v4", "example.com/gitlab"},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			var opts []gitlab.ClientOptionFunc
			if tt.url != "" {
				opts = append(opts, gitlab.WithBaseURL(tt.url))
			}
			client, err := gitlab.NewClient("token", opts...)
			require.NoError(t, err)
			assert.Equal(t, tt.want, instanceAddress(client.BaseURL()))
		})
	}

	assert.Empty(t, instanceAddress(nil))
}

func TestDetectAsInstance(t *testing.T) {
	asset := &inventory.Asset{}
	detectAsInstance(asset, "gitlab.example.com")

	require.NotNil(t, asset.Platform)
	assert.Equal(t, "gitlab-instance", asset.Platform.Name)
	assert.Equal(t, "GitLab Instance", asset.Platform.Title)
	assert.Equal(t, []string{"saas", "gitlab", "instance"}, asset.Platform.TechnologyUrlSegments)
	assert.Equal(t, "GitLab Instance gitlab.example.com", asset.Name)
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/gitlab/instance/gitlab.example.com"}, asset.PlatformIds)
}

func TestAssetRoot(t *testing.T) {
	assert.Equal(t, "gitlab.settings", assetRoot(instancePlatform()))
	assert.Equal(t, "gitlab.group", assetRoot(groupPlatform()))
	assert.Equal(t, "gitlab.project", assetRoot(projectPlatform()))
	assert.Equal(t, "gitlab.group", assetRoot(nil))
}

// repoid.RepositoryPlatformID builds a project's id from its git remote, for
// scanners that have no connection. It must give the path-based id this
// provider gives the same project.
func TestProjectIDFromPathsMatchesSDK(t *testing.T) {
	// Synthetic: group full paths and project paths as the GitLab API reports
	// them (Namespace.FullPath, Project.Path), with the remotes GitLab hands
	// out for them; no target showed these.
	tests := []struct {
		groupFullPath string
		projectPath   string
		remotes       []string
	}{
		{"group", "project", []string{
			"https://gitlab.com/group/project.git",
			"git@gitlab.com:group/project.git",
			"https://gitlab-ci-token:" + "tok@gitlab.com/group/project.git",
		}},
		{"group/sub/subsub", "project", []string{
			"https://gitlab.com/group/sub/subsub/project.git",
			"git@gitlab.com:group/sub/subsub/project.git",
			"ssh://git@gitlab.com:22/group/sub/subsub/project",
		}},
		{"Group/Sub", "My.Project", []string{
			"https://gitlab.example.com:8443/Group/Sub/My.Project.git",
			"git@gitlab.example.com:Group/Sub/My.Project.git",
		}},
	}
	opts := repoid.Options{ForgeHosts: map[string]repoid.ForgeKind{"gitlab.example.com": repoid.ForgeGitLab}}
	for _, tt := range tests {
		want := newGitLabProjectIDFromPaths(tt.groupFullPath, tt.projectPath)
		for _, remote := range tt.remotes {
			r, err := repoid.ParseGitRemote(remote)
			require.NoError(t, err, remote)
			got, kind, err := repoid.RepositoryPlatformID(r, opts)
			require.NoError(t, err, remote)
			assert.Equal(t, want, got, remote)
			assert.Equal(t, repoid.ForgeGitLab, kind, remote)
		}
	}
}
