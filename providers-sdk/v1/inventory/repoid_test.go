// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package inventory

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

const repoIDPrefix = "//platformid.api.mondoo.app/runtime/"

// Every remote in a row names the same repository, so every remote in a row
// must give the row's id.
func TestRepositoryPlatformID(t *testing.T) {
	tests := []struct {
		name    string
		want    string
		remotes []string
	}{
		{
			// Measured: the id equals the GitHub provider's golden vector
			// (providers/github/connection/platform_test.go,
			// TestNewGitHubRepoIdentifier, owner mondoohq, repository cnquery).
			name: "github.com",
			want: repoIDPrefix + "github/owner/mondoohq/repository/cnquery",
			remotes: []string{
				// Synthetic: URL spellings of the same repository; no target showed these.
				"https://github.com/mondoohq/cnquery",
				"https://github.com/mondoohq/cnquery.git",
				"https://github.com/mondoohq/cnquery/",
				"https://github.com/mondoohq/cnquery.git/",
				"https://GitHub.com/mondoohq/cnquery.git",
				"https://token@github.com/mondoohq/cnquery.git",
				"https://user:p@ss@github.com/mondoohq/cnquery.git",
				"git@github.com:mondoohq/cnquery.git",
				"git@github.com:mondoohq/cnquery",
				"ssh://git@github.com/mondoohq/cnquery.git",
				"ssh://git@github.com:22/mondoohq/cnquery.git",
				"ssh://git@ssh.github.com:443/mondoohq/cnquery.git",
				"  https://github.com/mondoohq/cnquery  ",
			},
		},
		{
			// Synthetic: gitlab.com path ids, which the GitLab provider also
			// mints as a project's second platform id; no target showed these.
			name: "gitlab.com top-level group",
			want: repoIDPrefix + "gitlab/group/acme/project/api",
			remotes: []string{
				"https://gitlab.com/acme/api.git",
				"git@gitlab.com:acme/api.git",
				"ssh://git@altssh.gitlab.com:443/acme/api.git",
			},
		},
		{
			// Synthetic: a nested group keeps its '/'; no target showed this.
			name: "gitlab.com nested group",
			want: repoIDPrefix + "gitlab/group/acme/backend/team/project/service",
			remotes: []string{
				"https://gitlab.com/acme/backend/team/service.git",
				"git@gitlab.com:acme/backend/team/service.git",
			},
		},
		{
			// Measured: the id equals the Azure DevOps provider's golden vector
			// (providers/azuredevops/connection/platform_test.go).
			name: "azure devops, project with a space",
			want: repoIDPrefix + "azuredevops/organization/mondoo-ado-scan-test/project/scan%20test/repository/ado-scan-test-iac",
			remotes: []string{
				// Synthetic: the three Azure DevOps URL shapes; no target showed these.
				"https://dev.azure.com/mondoo-ado-scan-test/scan%20test/_git/ado-scan-test-iac",
				"https://mondoo-ado-scan-test.visualstudio.com/scan%20test/_git/ado-scan-test-iac",
				"https://mondoo-ado-scan-test.visualstudio.com/DefaultCollection/scan%20test/_git/ado-scan-test-iac",
				"git@ssh.dev.azure.com:v3/mondoo-ado-scan-test/scan%20test/ado-scan-test-iac",
			},
		},
		{
			// Synthetic: Azure DevOps names are case-insensitive, and a query
			// or fragment copied from the web UI is not part of the name.
			name: "azure devops, case and web UI URLs",
			want: repoIDPrefix + "azuredevops/organization/contoso/project/payments/repository/api",
			remotes: []string{
				"https://dev.azure.com/contoso/payments/_git/api",
				"https://dev.azure.com/contoso/payments/_git/api/",
				"https://contoso@dev.azure.com/contoso/payments/_git/api",
				"https://DEV.AZURE.COM/Contoso/Payments/_git/API",
				"https://Contoso.VisualStudio.com/payments/_git/api",
				"ssh://git@ssh.dev.azure.com:22/v3/contoso/payments/api",
				"https://dev.azure.com/contoso/payments/_git/api?path=/main.tf&version=GBmain",
				"https://contoso.visualstudio.com/payments/_git/api#readme",
			},
		},
		{
			// Synthetic: a self-hosted host gets the generic git id with the
			// host lower-cased and without its port.
			name: "self-hosted host",
			want: repoIDPrefix + "git/git.example.com/team/svc",
			remotes: []string{
				"https://git.example.com/team/svc.git",
				"https://Git.Example.COM:8443/team/svc.git",
				"git@git.example.com:team/svc.git",
				"ssh://git@git.example.com:2222/team/svc",
			},
		},
		{
			// Synthetic: an IPv6 literal host; no target showed this.
			name:    "ipv6 host",
			want:    repoIDPrefix + "git/::1/team/svc",
			remotes: []string{"https://[::1]:8080/team/svc.git", "git@[::1]:team/svc.git"},
		},
	}
	for _, tt := range tests {
		for _, remote := range tt.remotes {
			t.Run(tt.name+"/"+remote, func(t *testing.T) {
				got, ok := RepositoryPlatformID(remote)
				assert.True(t, ok)
				assert.Equal(t, tt.want, got)
			})
		}
	}
}

// Synthetic: owner and repository keep their case on GitHub, GitLab and other
// hosts. The GitHub provider mints its ids from the case the API returns, so
// a URL written in another case gives an id the provider does not mint; this
// is the documented behaviour, not folded here.
func TestRepositoryPlatformIDKeepsOwnerCase(t *testing.T) {
	got, ok := RepositoryPlatformID("https://GITHUB.COM/MondooHQ/CNQuery.git")
	assert.True(t, ok)
	assert.Equal(t, repoIDPrefix+"github/owner/MondooHQ/repository/CNQuery", got)

	got, ok = RepositoryPlatformID("https://gitlab.com/Acme/API")
	assert.True(t, ok)
	assert.Equal(t, repoIDPrefix+"gitlab/group/Acme/project/API", got)
}

// GitHub Enterprise hosts get the generic git id, as code scanners send it.
// The GitHub provider mints a host-qualified GitHub id for the same
// repository, so the two do not join today.
func TestRepositoryPlatformIDGitHubEnterpriseDiffersFromGitHubProvider(t *testing.T) {
	// Measured: the GitHub provider's golden vectors 2 and 4
	// (providers/github/connection/platform_test.go,
	// TestRepoIdentifierGoldenVectors), owner acme, repository app.
	githubProvider := map[string]string{
		"https://github.acme.com/acme/app.git": repoIDPrefix + "github/host/github.acme.com/owner/acme/repository/app",
		"https://acme.ghe.com/acme/app.git":    repoIDPrefix + "github/host/acme.ghe.com/owner/acme/repository/app",
	}
	want := map[string]string{
		"https://github.acme.com/acme/app.git": repoIDPrefix + "git/github.acme.com/acme/app",
		"https://acme.ghe.com/acme/app.git":    repoIDPrefix + "git/acme.ghe.com/acme/app",
	}
	for remote, id := range want {
		got, ok := RepositoryPlatformID(remote)
		assert.True(t, ok, remote)
		assert.Equal(t, id, got, remote)
		assert.NotEqual(t, githubProvider[remote], got, remote)
	}
}

// Synthetic: remotes that name no owner and repository, or a shape no
// repository asset can have.
func TestRepositoryPlatformIDRejects(t *testing.T) {
	for _, remote := range []string{
		"",
		"   ",
		"https://github.com",
		"https://github.com/",
		"https://github.com/mondoohq",
		"https://github.com/mondoohq/",
		"git@github.com:cnquery.git",
		"https://github.com/a/b/c", // a GitHub owner holds no '/'
		"owner/repo",               // no host: "owner" is taken for one
		// Azure DevOps shapes that do not name an organization, a project
		// and a repository.
		// Unlike the code scanners' copy, which mints
		// organization/contoso/project/_git for this remote.
		"https://dev.azure.com/contoso/_git/api",
		"https://dev.azure.com/contoso/payments/_git/api/extra",
		"https://dev.azure.com/contoso/scan%2Fx/_git/api",
		"https://dev.azure.com/contoso/scan%zzx/_git/api",
		"https://dev.azure.com/contoso/payments/_git/a%3Fb",
		"https://dev.azure.com/contoso/payments/_git/ado%E2%80%AEcai",
		"https://dev.azure.com/contoso/%20/_git/api",
	} {
		t.Run(remote, func(t *testing.T) {
			got, ok := RepositoryPlatformID(remote)
			assert.False(t, ok, "got %q", got)
			assert.Empty(t, got)
		})
	}
}

// Synthetic: look-alike hosts are not Azure DevOps and are not folded onto it.
func TestRepositoryPlatformIDAzureDevOpsLookalikeHosts(t *testing.T) {
	for remote, want := range map[string]string{
		"https://dev.azure.com.example.com/contoso/payments/_git/api": repoIDPrefix + "git/dev.azure.com.example.com/contoso/payments/_git/api",
		"https://a.b.visualstudio.com/payments/_git/api":              repoIDPrefix + "git/a.b.visualstudio.com/payments/_git/api",
		// strings.ToLower maps U+212A (Kelvin sign) to "k"
		// ssh without v3 is not one of the three shapes
		"git@ssh.dev.azure.com:contoso/payments/api":           repoIDPrefix + "git/ssh.dev.azure.com/contoso/payments/api",
		"https://\u212Aorg.visualstudio.com/payments/_git/api": repoIDPrefix + "git/korg.visualstudio.com/payments/_git/api",
	} {
		got, ok := RepositoryPlatformID(remote)
		assert.True(t, ok, remote)
		assert.Equal(t, want, got, remote)
		assert.NotContains(t, got, "azuredevops", remote)
	}
}

func TestParseGitRemote(t *testing.T) {
	tests := []struct{ remote, host, owner, repo string }{
		// Synthetic: each covers one split rule.
		{"https://github.com/o/r.git", "github.com", "o", "r"},
		{"git@github.com:o/r.git", "github.com", "o", "r"},
		{"https://user@host.example/o/r", "host.example", "o", "r"},
		{"https://host.example/o/r/.git", "host.example", "o", "r"},
		{"https://host.example/o/@scope/r", "host.example", "o/@scope", "r"},
		{"https://dev.azure.com/Contoso/P/_git/R", "dev.azure.com", "contoso/P", "R"},
		{"https://github.com", "github.com", "", ""},
		{"", "", "", ""},
	}
	for _, tt := range tests {
		h, o, r := ParseGitRemote(tt.remote)
		assert.Equal(t, []string{tt.host, tt.owner, tt.repo}, []string{h, o, r}, tt.remote)
	}
}
