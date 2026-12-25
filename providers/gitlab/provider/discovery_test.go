// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/gitlab/connection"
)

func TestIsSubgroup(t *testing.T) {
	// GitLab group names are display names and never contain a "/", so the
	// nesting has to be read off FullPath. Testing Name instead meant the
	// "skip subgroup discovery for a subgroup" guard never fired.
	tests := []struct {
		name  string
		group *gitlab.Group
		want  bool
	}{
		{"top-level group", &gitlab.Group{Name: "acme", Path: "acme", FullPath: "acme"}, false},
		{"subgroup", &gitlab.Group{Name: "platform", Path: "platform", FullPath: "acme/platform"}, true},
		{"deeply nested", &gitlab.Group{Name: "api", Path: "api", FullPath: "acme/platform/api"}, true},
		{
			"display name differs from path",
			&gitlab.Group{Name: "Platform Team", Path: "platform", FullPath: "acme/platform"},
			true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, isSubgroup(tt.group))
		})
	}
}

func TestIacDir(t *testing.T) {
	// Repository paths are POSIX. Using path/filepath here rewrote separators
	// on Windows, so the directory handed to the chained helm/kustomize
	// connections could not be found inside the clone.
	tests := []struct {
		path string
		want string
	}{
		{"Chart.yaml", ""},
		{"charts/frontend/Chart.yaml", "charts/frontend"},
		{"deploy/overlays/prod/kustomization.yaml", "deploy/overlays/prod"},
		{"a/b/c/d.yaml", "a/b/c"},
		{"", ""},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			got := iacDir(tt.path)
			assert.Equal(t, tt.want, got)
			assert.NotContains(t, got, `\`, "repo paths must stay POSIX-separated")
		})
	}
}

func TestIsHiddenPath(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{"Chart.yaml", false},
		{"charts/frontend/Chart.yaml", false},
		{".gitlab-ci.yml", true},
		{".gitlab/CODEOWNERS", true},
		{"a/.hidden/b.yaml", true},
		{"a/b/.env", true},
		{"", false},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			assert.Equal(t, tt.want, isHiddenPath(tt.path))
		})
	}
}

func TestIsDockerfile(t *testing.T) {
	for _, base := range []string{"Dockerfile", "Dockerfile.prod", "app.Dockerfile", "app.dockerfile"} {
		assert.True(t, isDockerfile(base), base)
	}
	for _, base := range []string{"Chart.yaml", "README.md", "docker-compose.yml", "Dockerfilex"} {
		assert.False(t, isDockerfile(base), base)
	}
}

func TestIsKustomization(t *testing.T) {
	for _, base := range []string{"kustomization.yaml", "kustomization.yml", "Kustomization"} {
		assert.True(t, isKustomization(base), base)
	}
	for _, base := range []string{"Chart.yaml", "values.yaml", "kustomize.yaml"} {
		assert.False(t, isKustomization(base), base)
	}
}

// fakeInstance serves the endpoints instance discovery reads. GET /user answers
// with isAdmin, and the group listing is empty. Every request path is counted
// so a test can tell whether a call was made at all.
func fakeInstance(t *testing.T, isAdmin bool) (*httptest.Server, map[string]int) {
	t.Helper()
	var mu sync.Mutex
	calls := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		calls[r.URL.Path]++
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/v4/user":
			// Synthetic: the fields of GET /user that discovery reads.
			fmt.Fprintf(w, `{"id": 1, "username": "root", "is_admin": %t}`, isAdmin)
		case "/api/v4/groups":
			fmt.Fprint(w, `[]`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, calls
}

func testConn(t *testing.T, options map[string]string, targets ...string) *connection.GitLabConnection {
	t.Helper()
	conf := &inventory.Config{
		Type:    ConnectionType,
		Options: options,
		Credentials: []*vault.Credential{
			vault.NewPasswordCredential("", "token"),
		},
		Discover: &inventory.Discovery{Targets: targets},
	}
	conn, err := connection.NewGitLabConnection(7, &inventory.Asset{}, conf)
	require.NoError(t, err)
	return conn
}

func TestWantsInstance(t *testing.T) {
	whole := testConn(t, map[string]string{})
	group := testConn(t, map[string]string{"group": "acme"})
	project := testConn(t, map[string]string{"group": "acme", "project": "api"})

	assert.True(t, wantsInstance([]string{DiscoveryInstance}, whole))
	assert.True(t, wantsInstance([]string{DiscoveryInstance}, group))
	assert.True(t, wantsInstance([]string{DiscoveryAuto}, whole))
	// auto on a scan scoped with --group or --project stays about that scope
	assert.False(t, wantsInstance([]string{DiscoveryAuto}, group))
	assert.False(t, wantsInstance([]string{DiscoveryAuto}, project))
	assert.False(t, wantsInstance([]string{DiscoveryGroup, DiscoveryProject}, whole))
}

func TestExpandTargets(t *testing.T) {
	// Synthetic: target lists as the CLI passes them.
	everything := []string{
		"auto", "groups", "projects", "terraform", "k8s-manifests",
		"cloudformation", "dockerfiles", "bicep", "helm", "kustomize",
	}
	assert.Equal(t, everything, expandTargets([]string{"all"}))
	assert.Equal(t, append(everything, "instance"), expandTargets([]string{"groups", "all", "instance"}))
	assert.Equal(t, []string{"projects"}, expandTargets([]string{"projects"}))
}

func TestDiscoverInstance(t *testing.T) {
	s := Init()

	t.Run("administrator token yields the instance asset", func(t *testing.T) {
		srv, calls := fakeInstance(t, true)
		conn := testConn(t, map[string]string{"url": srv.URL, "group": "acme", "project": "api"})

		asset := s.discoverInstance(conn, true)
		require.NotNil(t, asset)
		assert.Equal(t, 1, calls["/api/v4/user"])

		address := strings.TrimPrefix(srv.URL, "http://")
		assert.Equal(t, "gitlab-instance", asset.Platform.Name)
		assert.Equal(t, []string{newGitLabInstanceID(address)}, asset.PlatformIds)

		require.Len(t, asset.Connections, 1)
		conf := asset.Connections[0]
		assert.Equal(t, GitlabInstanceConnection, conf.Type)
		// group and project are not carried over, or the connection would
		// resolve them
		assert.Equal(t, map[string]string{"url": srv.URL}, conf.Options)
		assert.Empty(t, conf.Discover.GetTargets())
		assert.Equal(t, uint32(7), conf.ParentConnectionId)
		require.Len(t, conf.Credentials, 1)
	})

	t.Run("non-administrator token yields nothing", func(t *testing.T) {
		srv, calls := fakeInstance(t, false)
		conn := testConn(t, map[string]string{"url": srv.URL})

		assert.Nil(t, s.discoverInstance(conn, false))
		assert.Equal(t, 1, calls["/api/v4/user"])
	})

	t.Run("a failed user lookup yields nothing", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, `{"message":"401 Unauthorized"}`, http.StatusUnauthorized)
		}))
		t.Cleanup(srv.Close)
		conn := testConn(t, map[string]string{"url": srv.URL})

		assert.Nil(t, s.discoverInstance(conn, true))
	})

}

func TestIsGitLabSaaS(t *testing.T) {
	// Synthetic: addresses as instanceAddress produces them.
	assert.True(t, isGitLabSaaS("gitlab.com"))
	assert.True(t, isGitLabSaaS("www.gitlab.com"))
	assert.False(t, isGitLabSaaS("gitlab.example.com"))
	assert.False(t, isGitLabSaaS("example.com/gitlab.com"))
	assert.False(t, isGitLabSaaS("customer.gitlab-dedicated.com"))
}

func TestDiscoverTargetsInstance(t *testing.T) {
	s := Init()

	t.Run("instance alone lists no groups", func(t *testing.T) {
		srv, calls := fakeInstance(t, true)
		conn := testConn(t, map[string]string{"url": srv.URL}, DiscoveryInstance)

		inv, err := s.discover(&inventory.Asset{}, conn)
		require.NoError(t, err)
		require.NotNil(t, inv)
		require.Len(t, inv.Spec.Assets, 1)
		assert.Equal(t, "gitlab-instance", inv.Spec.Assets[0].Platform.Name)
		assert.Zero(t, calls["/api/v4/groups"])
	})

	t.Run("auto includes the instance for an administrator", func(t *testing.T) {
		srv, calls := fakeInstance(t, true)
		conn := testConn(t, map[string]string{"url": srv.URL}, DiscoveryAuto)

		inv, err := s.discover(&inventory.Asset{}, conn)
		require.NoError(t, err)
		require.NotNil(t, inv)
		require.Len(t, inv.Spec.Assets, 1)
		assert.Equal(t, "gitlab-instance", inv.Spec.Assets[0].Platform.Name)
		assert.Equal(t, 1, calls["/api/v4/groups"])
	})

	t.Run("auto skips the instance for a non-administrator", func(t *testing.T) {
		srv, _ := fakeInstance(t, false)
		conn := testConn(t, map[string]string{"url": srv.URL}, DiscoveryAuto)

		inv, err := s.discover(&inventory.Asset{}, conn)
		require.NoError(t, err)
		assert.Nil(t, inv)
	})

	t.Run("groups does not ask whether the token is an administrator", func(t *testing.T) {
		srv, calls := fakeInstance(t, true)
		conn := testConn(t, map[string]string{"url": srv.URL}, DiscoveryGroup)

		_, err := s.discover(&inventory.Asset{}, conn)
		require.NoError(t, err)
		assert.Zero(t, calls["/api/v4/user"])
	})
}

func TestGitCredentials(t *testing.T) {
	// Synthetic: the two credentials ParseCLI builds, a personal access token
	// and a glab OAuth token.
	in := []*vault.Credential{
		vault.NewPasswordCredential("", "glpat"),
		{Type: vault.CredentialType_bearer, Secret: []byte("oauth")},
	}
	out := gitCredentials(in)
	require.Len(t, out, 2)
	for i, want := range []string{"glpat", "oauth"} {
		assert.Equal(t, vault.CredentialType_password, out[i].Type)
		assert.Equal(t, "oauth2", out[i].User)
		assert.Equal(t, want, string(out[i].Secret))
	}
	// The parent connection keeps its own credential types.
	assert.Equal(t, vault.CredentialType_bearer, in[1].Type)
	assert.Empty(t, in[0].User)
}
