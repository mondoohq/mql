// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/inventory/repoid"
)

func TestNewGithubOrgPlatform(t *testing.T) {
	pf := NewGithubOrgPlatform("mondoohq")
	assert.NotNil(t, pf)
	assert.Equal(t, "github-org", pf.Name)
	assert.Equal(t, "GitHub Organization", pf.Title)
	assert.Equal(t, "api", pf.Kind)
	assert.Equal(t, "github", pf.Runtime)
	assert.Equal(t, []string{"github"}, pf.Family)
	assert.Equal(t, []string{"saas", "github", "organization", "mondoohq", "organization"}, pf.TechnologyUrlSegments)
}

func TestNewGithubUserPlatform(t *testing.T) {
	pf := NewGithubUserPlatform("octocat")
	assert.NotNil(t, pf)
	assert.Equal(t, "github-user", pf.Name)
	assert.Equal(t, "api", pf.Kind)
	assert.Equal(t, []string{"saas", "github", "user"}, pf.TechnologyUrlSegments)
}

func TestNewGitHubRepoPlatform(t *testing.T) {
	pf := NewGitHubRepoPlatform("mondoohq", "cnquery")
	assert.NotNil(t, pf)
	assert.Equal(t, "github-repo", pf.Name)
	assert.Equal(t, "api", pf.Kind)
	assert.Equal(t, []string{"saas", "github", "organization", "mondoohq", "repository"}, pf.TechnologyUrlSegments)
}

func TestNewGithubOrgIdentifier(t *testing.T) {
	assert.Equal(t,
		"//platformid.api.mondoo.app/runtime/github/organization/mondoohq",
		NewGithubOrgIdentifier("mondoohq"),
	)
}

func TestNewGithubUserIdentifier(t *testing.T) {
	assert.Equal(t,
		"//platformid.api.mondoo.app/runtime/github/user/octocat",
		NewGithubUserIdentifier("octocat"),
	)
}

func TestNewGitHubRepoIdentifier(t *testing.T) {
	assert.Equal(t,
		"//platformid.api.mondoo.app/runtime/github/owner/mondoohq/repository/cnquery",
		NewGitHubRepoIdentifier("mondoohq", "cnquery"),
	)
}

func TestHostIdentifiers(t *testing.T) {
	tests := []struct {
		name          string
		enterpriseURL string
		org           string
		user          string
		repo          string
	}{
		{
			name:          "github.com without an enterprise url",
			enterpriseURL: "",
			org:           "//platformid.api.mondoo.app/runtime/github/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/owner/acme/repository/app",
		},
		{
			name:          "github.com as the enterprise url",
			enterpriseURL: "https://github.com",
			org:           "//platformid.api.mondoo.app/runtime/github/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/owner/acme/repository/app",
		},
		{
			name:          "enterprise cloud with data residency",
			enterpriseURL: "https://acme.ghe.com",
			org:           "//platformid.api.mondoo.app/runtime/github/host/acme.ghe.com/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/host/acme.ghe.com/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/host/acme.ghe.com/owner/acme/repository/app",
		},
		{
			name:          "api host and api path give the web host",
			enterpriseURL: "https://api.acme.ghe.com/api/v3/",
			org:           "//platformid.api.mondoo.app/runtime/github/host/acme.ghe.com/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/host/acme.ghe.com/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/host/acme.ghe.com/owner/acme/repository/app",
		},
		{
			name:          "upper-case host",
			enterpriseURL: "https://ACME.GHE.com/",
			org:           "//platformid.api.mondoo.app/runtime/github/host/acme.ghe.com/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/host/acme.ghe.com/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/host/acme.ghe.com/owner/acme/repository/app",
		},
		{
			name:          "api.github.com as the enterprise url",
			enterpriseURL: "https://api.github.com",
			org:           "//platformid.api.mondoo.app/runtime/github/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/owner/acme/repository/app",
		},
		{
			name:          "enterprise server on a custom domain",
			enterpriseURL: "https://github.example.com",
			org:           "//platformid.api.mondoo.app/runtime/github/host/github.example.com/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/host/github.example.com/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/host/github.example.com/owner/acme/repository/app",
		},
		{
			name:          "enterprise server with a port",
			enterpriseURL: "https://github.example.com:8443",
			org:           "//platformid.api.mondoo.app/runtime/github/host/github.example.com/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/host/github.example.com/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/host/github.example.com/owner/acme/repository/app",
		},
		{
			name:          "enterprise server keeps an api label",
			enterpriseURL: "https://api.example.com",
			org:           "//platformid.api.mondoo.app/runtime/github/host/api.example.com/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/host/api.example.com/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/host/api.example.com/owner/acme/repository/app",
		},
		{
			name:          "host name with an invalid character",
			enterpriseURL: "https://git_hub.example.com",
			org:           "//platformid.api.mondoo.app/runtime/github/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/owner/acme/repository/app",
		},
		{
			name:          "host name with an empty label",
			enterpriseURL: "https://github..example.com",
			org:           "//platformid.api.mondoo.app/runtime/github/organization/acme",
			user:          "//platformid.api.mondoo.app/runtime/github/user/octocat",
			repo:          "//platformid.api.mondoo.app/runtime/github/owner/acme/repository/app",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := NewGithubConnection(1, &inventory.Asset{
				Connections: []*inventory.Config{{
					Options: map[string]string{
						OPTION_TOKEN:          "token",
						OPTION_ENTERPRISE_URL: tt.enterpriseURL,
					},
				}},
			})
			require.NoError(t, err)
			assert.Equal(t, tt.org, conn.OrgIdentifier("acme"))
			assert.Equal(t, tt.user, conn.UserIdentifier("octocat"))
			assert.Equal(t, tt.repo, conn.RepoIdentifier("acme", "app"))
		})
	}
}

// Other tools that build GitHub platform ids pin the same vectors. Change a
// vector only together with them.
var repoGoldenVectors = []struct {
	name          string
	enterpriseURL string
	repo          string
}{
	{"1 no enterprise url", "", goldenPrefix + "owner/acme/repository/app"},
	{"1 github.com", "https://github.com", goldenPrefix + "owner/acme/repository/app"},
	{"2 custom domain", "https://github.acme.com", goldenPrefix + "host/github.acme.com/owner/acme/repository/app"},
	{"3 upper case", "https://GitHub.Acme.com/", goldenPrefix + "host/github.acme.com/owner/acme/repository/app"},
	{"4 ghe.com", "https://acme.ghe.com", goldenPrefix + "host/acme.ghe.com/owner/acme/repository/app"},
	{"5 api label on ghe.com", "https://api.acme.ghe.com", goldenPrefix + "host/acme.ghe.com/owner/acme/repository/app"},
	{"6 api label on another host", "https://api.github.acme.com", goldenPrefix + "host/api.github.acme.com/owner/acme/repository/app"},
}

const goldenPrefix = "//platformid.api.mondoo.app/runtime/github/"

func TestRepoIdentifierGoldenVectors(t *testing.T) {
	const p = goldenPrefix
	tests := repoGoldenVectors
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.repo, newTestConnection(t, tt.enterpriseURL).RepoIdentifier("acme", "app"))
		})
	}

	// The organization id of vectors 1 and 2.
	assert.Equal(t, p+"organization/acme", newTestConnection(t, "").OrgIdentifier("acme"))
	assert.Equal(t, p+"organization/acme", newTestConnection(t, "https://github.com").OrgIdentifier("acme"))
	assert.Equal(t, p+"host/github.acme.com/organization/acme", newTestConnection(t, "https://github.acme.com").OrgIdentifier("acme"))

	// Not a shared vector: the port is not part of the host.
	assert.Equal(t, p+"host/github.acme.com/owner/acme/repository/app", newTestConnection(t, "https://github.acme.com:8443").RepoIdentifier("acme", "app"))
}

// repoid.RepositoryPlatformID builds the repository id from a git remote, for
// scanners that have no connection. It must give the id this provider gives
// the same repository, for the golden vectors and for every enterprise URL
// TestHostIdentifiers holds.
func TestRepoIdentifierMatchesSDK(t *testing.T) {
	enterpriseURLs := []string{
		"https://github.com",
		"https://acme.ghe.com",
		"https://api.acme.ghe.com/api/v3/",
		"https://ACME.GHE.com/",
		"https://api.github.com",
		"https://github.example.com",
		"https://github.example.com:8443",
		"https://api.example.com",
	}
	for _, v := range repoGoldenVectors {
		if v.enterpriseURL != "" {
			enterpriseURLs = append(enterpriseURLs, v.enterpriseURL)
		}
	}
	for _, enterpriseURL := range enterpriseURLs {
		u, err := url.Parse(enterpriseURL)
		require.NoError(t, err)
		// The provider is told that the host is GitHub by being connected to
		// it. A scanner that only has the remote is told by the host mapping.
		opts := repoid.Options{ForgeHosts: map[string]repoid.ForgeKind{u.Hostname(): repoid.ForgeGitHub}}
		want := newTestConnection(t, enterpriseURL).RepoIdentifier("acme", "app")

		for _, remote := range []string{
			"https://" + u.Host + "/acme/app.git",
			"https://x-access-token:" + "tok@" + u.Host + "/acme/app",
			"ssh://git@" + u.Hostname() + ":22/acme/app.git",
			"git@" + u.Hostname() + ":acme/app.git",
		} {
			r, err := repoid.ParseGitRemote(remote)
			require.NoError(t, err, remote)
			got, kind, err := repoid.RepositoryPlatformID(r, opts)
			require.NoError(t, err, remote)
			assert.Equal(t, want, got, remote)
			assert.Equal(t, repoid.ForgeGitHub, kind, remote)
		}
	}

	// The vector without an enterprise URL is github.com.
	r, err := repoid.ParseGitRemote("git@github.com:acme/app.git")
	require.NoError(t, err)
	got, _, err := repoid.RepositoryPlatformID(r, repoid.Options{})
	require.NoError(t, err)
	assert.Equal(t, repoGoldenVectors[0].repo, got)
	assert.Equal(t, newTestConnection(t, "").RepoIdentifier("acme", "app"), got)

	// The one difference: for a host name that is not a DNS name the
	// connection writes the github.com id. From a remote that would give a
	// repository on such a host the id of the github.com repository of the
	// same name, so the SDK function returns an error instead.
	for _, host := range []string{"git_hub.example.com"} {
		assert.Equal(t, repoGoldenVectors[0].repo, newTestConnection(t, "https://"+host).RepoIdentifier("acme", "app"))
		r, err := repoid.ParseGitRemote("https://" + host + "/acme/app.git")
		require.NoError(t, err)
		_, _, err = repoid.RepositoryPlatformID(r, repoid.Options{ForgeHosts: map[string]repoid.ForgeKind{host: repoid.ForgeGitHub}})
		assert.ErrorIs(t, err, repoid.ErrMalformedRemote)
	}
}

func newTestConnection(t *testing.T, enterpriseURL string) *GithubConnection {
	t.Helper()
	conn, err := NewGithubConnection(1, &inventory.Asset{
		Connections: []*inventory.Config{{
			Options: map[string]string{
				OPTION_TOKEN:          "token",
				OPTION_ENTERPRISE_URL: enterpriseURL,
			},
		}},
	})
	require.NoError(t, err)
	return conn
}
