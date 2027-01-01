// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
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

// groupServer serves one group with one project below prefix. Another
// installation of GitLab has the same numbers and paths for its own.
func groupServer(t *testing.T, prefix string) *httptest.Server {
	t.Helper()
	const group = `{"id": 5, "name": "Acme", "path": "acme", "full_path": "acme"}`
	const project = `{"id": 9, "name": "api", "path": "api", "name_with_namespace": "Acme / api",
		"path_with_namespace": "acme/api", "namespace": {"id": 5, "path": "acme", "full_path": "acme"}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch strings.TrimPrefix(r.URL.Path, prefix+"/api/v4/") {
		case "groups/acme", "groups/5":
			fmt.Fprint(w, group)
		case "groups/acme/subgroups", "groups/acme/descendant_groups":
			fmt.Fprint(w, `[]`)
		case "groups":
			fmt.Fprint(w, "["+group+"]")
		case "groups/acme/projects":
			fmt.Fprint(w, "["+project+"]")
		case "projects/acme/api", "projects/9":
			fmt.Fprint(w, project)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGroupAndProjectPlatformIDs(t *testing.T) {
	s := Init()
	const root = "//platformid.api.mondoo.app/runtime/gitlab"

	// Synthetic: spellings of --url. The ids for gitlab.com are the ones its
	// assets already have and must never change.
	tests := []struct {
		url   string
		scope string
	}{
		{"", ""},
		{"https://gitlab.com", ""},
		{"https://GitLab.com/", ""},
		{"https://gitlab.com:443/api/v4/", ""},
		{"https://www.gitlab.com", ""},
		{"https://gitlab.example.com", "/host/gitlab.example.com"},
		{"https://GitLab.Example.com/api/v4/", "/host/gitlab.example.com"},
		{"https://gitlab.example.com:443/", "/host/gitlab.example.com"},
		{"http://gitlab.example.com:80", "/host/gitlab.example.com"},
		{"https://gitlab.example.com:8443", "/host/gitlab.example.com:8443"},
		{"https://example.com/gitlab/", "/host/example.com/gitlab"},
		{"https://[2001:db8::1]:443", "/host/[2001:db8::1]"},
	}
	for _, tt := range tests {
		t.Run(tt.url, func(t *testing.T) {
			conn := testConn(t, map[string]string{"url": tt.url})

			group := &inventory.Asset{}
			require.NoError(t, s.detectAsGroup(group, conn, &gitlab.Group{ID: 5, Name: "Acme", FullPath: "acme"}))
			assert.Equal(t, []string{
				root + tt.scope + "/group/5",
				root + tt.scope + "/group/acme",
			}, group.PlatformIds)

			project := &inventory.Asset{}
			s.detectAsProject(project, conn, 5, "acme", &gitlab.Project{ID: 9, Name: "api", Path: "api"})
			assert.Equal(t, []string{
				root + tt.scope + "/group/5/project/9",
				root + tt.scope + "/group/acme/project/api",
			}, project.PlatformIds)
		})
	}

	assert.Empty(t, platformIDScope(nil))
}

// A group or project has to be the same asset whether it is scanned directly
// or found by discovery, and a different one on another instance.
func TestDetectMatchesDiscovery(t *testing.T) {
	s := Init()
	seen := map[string]bool{}

	// Synthetic: one instance at the root of its host, one under a path.
	for _, prefix := range []string{"", "/gitlab"} {
		url := groupServer(t, prefix).URL + prefix

		group := &inventory.Asset{}
		require.NoError(t, s.detect(group, testConn(t, map[string]string{"url": url, "group": "acme"})))
		project := &inventory.Asset{}
		require.NoError(t, s.detect(project, testConn(t, map[string]string{"url": url, "group": "acme", "project": "api"})))

		inv, err := s.discover(&inventory.Asset{}, testConn(t, map[string]string{"url": url}, DiscoveryGroup, DiscoveryProject))
		require.NoError(t, err)
		require.NotNil(t, inv)
		require.Len(t, inv.Spec.Assets, 2)
		assert.Equal(t, group.PlatformIds, inv.Spec.Assets[0].PlatformIds)
		assert.Equal(t, project.PlatformIds, inv.Spec.Assets[1].PlatformIds)

		for _, id := range append(group.PlatformIds, project.PlatformIds...) {
			assert.False(t, seen[id], "%s is also the id of an asset on the other instance", id)
			seen[id] = true
		}
	}
}
