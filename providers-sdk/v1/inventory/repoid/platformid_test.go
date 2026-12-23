// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package repoid

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/urlx"
)

func mustParse(t *testing.T, raw string) GitRemote {
	t.Helper()
	r, err := ParseGitRemote(raw)
	require.NoError(t, err, raw)
	return r
}

// The hosts of the GitHub vectors that are GitHub Enterprise Server: nothing
// in their name says so, the caller does.
var gheServers = map[string]ForgeKind{
	"github.acme.com":     ForgeGitHub,
	"api.github.acme.com": ForgeGitHub,
}

func TestRepositoryPlatformIDGitHubGoldenVectors(t *testing.T) {
	const p = "//platformid.api.mondoo.app/runtime/github/"
	// Measured: the vectors of TestRepoIdentifierGoldenVectors in
	// providers/github/connection/platform_test.go, which compares the same
	// table against this function. The enterprise URL of a vector is the host
	// of the remote here.
	tests := []struct {
		name   string
		remote string
		want   string
	}{
		{"1 github.com", "https://github.com/acme/app.git", p + "owner/acme/repository/app"},
		{"2 custom domain", "https://github.acme.com/acme/app.git", p + "host/github.acme.com/owner/acme/repository/app"},
		{"3 upper case", "https://GitHub.Acme.com/acme/app.git", p + "host/github.acme.com/owner/acme/repository/app"},
		{"4 ghe.com", "https://acme.ghe.com/acme/app.git", p + "host/acme.ghe.com/owner/acme/repository/app"},
		{"5 api label on ghe.com", "https://api.acme.ghe.com/acme/app.git", p + "host/acme.ghe.com/owner/acme/repository/app"},
		{"6 api label on another host", "https://api.github.acme.com/acme/app.git", p + "host/api.github.acme.com/owner/acme/repository/app"},
		{"not shared: the port is not part of the host", "https://github.acme.com:8443/acme/app.git", p + "host/github.acme.com/owner/acme/repository/app"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			id, kind, err := RepositoryPlatformID(mustParse(t, tt.remote), Options{ForgeHosts: gheServers})
			require.NoError(t, err)
			assert.Equal(t, tt.want, id)
			assert.Equal(t, ForgeGitHub, kind)
		})
	}
}

func TestRepositoryPlatformIDIsTheSameForEverySpelling(t *testing.T) {
	const github = "//platformid.api.mondoo.app/runtime/github/owner/acme/repository/app"
	const ghes = "//platformid.api.mondoo.app/runtime/github/host/github.acme.com/owner/acme/repository/app"
	// Synthetic: one repository under every remote form; the two ids are
	// vectors 1 and 2 of the golden table above.
	tests := []struct {
		remote string
		want   string
	}{
		{"https://github.com/acme/app", github},
		{"https://github.com/acme/app.git", github},
		{"https://github.com/acme/app.git/", github},
		{"https://GITHUB.com/acme/app", github},
		{"http://github.com/acme/app", github},
		{"git://github.com/acme/app.git", github},
		{"ssh://git@github.com/acme/app.git", github},
		{"ssh://git@github.com:22/acme/app.git", github},
		{"ssh://git@ssh.github.com:443/acme/app.git", github},
		{"git@github.com:acme/app.git", github},
		{"git@github.com:acme/app", github},
		{"https://x-access-token:" + "tok@github.com/acme/app.git", github},
		{"https://github.com/acme/app.git?ref=main", github},
		{"https://github.acme.com/acme/app", ghes},
		{"https://user:" + "pw@github.acme.com:8443/acme/app.git", ghes},
		{"ssh://git@GitHub.Acme.com:2222/acme/app.git", ghes},
		{"git@github.acme.com:acme/app.git", ghes},
	}
	for _, tt := range tests {
		t.Run(tt.remote, func(t *testing.T) {
			id, kind, err := RepositoryPlatformID(mustParse(t, tt.remote), Options{ForgeHosts: gheServers})
			require.NoError(t, err)
			assert.Equal(t, tt.want, id)
			assert.Equal(t, ForgeGitHub, kind)
		})
	}
}

func TestRepositoryPlatformIDKeepsNameCase(t *testing.T) {
	// Synthetic: the GitHub provider writes owner and repository as it is
	// given them (providers/github/connection/platform.go,
	// NewGitHubRepoIdentifier); only the host is lower-cased.
	id, _, err := RepositoryPlatformID(mustParse(t, "https://GitHub.com/Acme/App.git"), Options{})
	require.NoError(t, err)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/github/owner/Acme/repository/App", id)
}

func TestRepositoryPlatformIDGitLab(t *testing.T) {
	const p = "//platformid.api.mondoo.app/runtime/gitlab/"
	hosts := map[string]ForgeKind{"GitLab.Example.com": ForgeGitLab}
	// Synthetic: the form of newGitLabProjectIDFromPaths in
	// providers/gitlab/provider/provider.go, which has no vector of its own.
	// TestProjectIDFromPathsMatchesSDK in that provider compares the function
	// with this one.
	tests := []struct {
		remote string
		want   string
	}{
		{"https://gitlab.com/group/project.git", p + "group/group/project/project"},
		{"git@gitlab.com:group/project.git", p + "group/group/project/project"},
		{"ssh://git@altssh.gitlab.com:443/group/project.git", p + "group/group/project/project"},
		{"https://gitlab.com/group/sub/subsub/project.git", p + "group/group/sub/subsub/project/project"},
		{"git@gitlab.com:group/sub/project", p + "group/group/sub/project/project"},
		{"https://gitlab.com/Group/Sub/Project", p + "group/Group/Sub/project/Project"},
		// The form has no host: a self-managed GitLab gives the same id.
		{"https://gitlab.example.com/group/sub/project.git", p + "group/group/sub/project/project"},
		{"ssh://git@gitlab.example.com:2222/group/sub/project.git", p + "group/group/sub/project/project"},
	}
	for _, tt := range tests {
		t.Run(tt.remote, func(t *testing.T) {
			id, kind, err := RepositoryPlatformID(mustParse(t, tt.remote), Options{ForgeHosts: hosts})
			require.NoError(t, err)
			assert.Equal(t, tt.want, id)
			assert.Equal(t, ForgeGitLab, kind)
		})
	}
}

func TestRepositoryPlatformIDAzureDevOps(t *testing.T) {
	// Measured: TestRepoIdentifierGolden in
	// providers/azuredevops/connection/platform_test.go.
	const golden = "//platformid.api.mondoo.app/runtime/azuredevops/organization/mondoo-ado-scan-test/project/scan%20test/repository/ado-scan-test-iac"
	for _, remote := range []string{
		"https://dev.azure.com/mondoo-ado-scan-test/scan%20test/_git/ado-scan-test-iac",
		"https://mondoo-ado-scan-test@dev.azure.com/mondoo-ado-scan-test/scan%20test/_git/ado-scan-test-iac",
		"git@ssh.dev.azure.com:v3/mondoo-ado-scan-test/scan%20test/ado-scan-test-iac",
		// Synthetic: letter case, and the older host names of the service.
		"https://dev.azure.com/Mondoo-ADO-Scan-Test/Scan%20Test/_git/ADO-Scan-Test-IaC",
		"https://mondoo-ado-scan-test.visualstudio.com/scan%20test/_git/ado-scan-test-iac",
		"https://mondoo-ado-scan-test.visualstudio.com/DefaultCollection/scan%20test/_git/ado-scan-test-iac",
		"mondoo-ado-scan-test@vs-ssh.visualstudio.com:v3/mondoo-ado-scan-test/scan%20test/ado-scan-test-iac",
	} {
		t.Run(remote, func(t *testing.T) {
			id, kind, err := RepositoryPlatformID(mustParse(t, remote), Options{})
			require.NoError(t, err)
			assert.Equal(t, golden, id)
			assert.Equal(t, ForgeAzureDevOps, kind)
		})
	}

	// Synthetic: the URL has no project when project and repository share a name.
	id, _, err := RepositoryPlatformID(mustParse(t, "https://dev.azure.com/exampleorg/_git/infra"), Options{})
	require.NoError(t, err)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/azuredevops/organization/exampleorg/project/infra/repository/infra", id)

	// Synthetic: paths the service does not hand out are no repository, with
	// or without a generic runtime.
	for _, remote := range []string{
		"https://dev.azure.com/exampleorg/infra",
		"https://dev.azure.com/exampleorg/project/infra",
		"git@ssh.dev.azure.com:exampleorg/project/infra",
		"git@ssh.dev.azure.com:v3/exampleorg/pro%2Fject/infra",
	} {
		id, kind, err := RepositoryPlatformID(mustParse(t, remote), Options{GenericRuntime: "terraform"})
		assert.ErrorIs(t, err, ErrMalformedRemote, remote)
		assert.Empty(t, id, remote)
		assert.Equal(t, ForgeAzureDevOps, kind, remote)
	}
}

func TestDetectForge(t *testing.T) {
	hosts := map[string]ForgeKind{
		"git.example.com":       ForgeGitHub,
		"Code.Example.com":      ForgeGitLab,
		"bitbucket.example.com": ForgeBitbucket,
		"tfs.example.com":       ForgeAzureDevOps,
		// A well-known host keeps its forge.
		"github.com": ForgeGitLab,
	}
	// Synthetic: well-known hosts, mapped hosts and hosts that only look like a forge.
	tests := []struct {
		host string
		want ForgeKind
	}{
		{"github.com", ForgeGitHub},
		{"GitHub.com", ForgeGitHub},
		{"tenant.ghe.com", ForgeGitHub},
		{"gitlab.com", ForgeGitLab},
		{"bitbucket.org", ForgeBitbucket},
		{"dev.azure.com", ForgeAzureDevOps},
		{"ssh.dev.azure.com", ForgeAzureDevOps},
		{"exampleorg.visualstudio.com", ForgeAzureDevOps},
		{"git.example.com", ForgeGitHub},
		{"GIT.example.com", ForgeGitHub},
		{"code.example.com", ForgeGitLab},
		{"bitbucket.example.com", ForgeBitbucket},
		{"tfs.example.com", ForgeAzureDevOps},
		{"gitlab.example.org", ForgeUnknown},
		{"github.example.org", ForgeUnknown},
		{"notgithub.com", ForgeUnknown},
		{"ghe.com.example.org", ForgeUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			assert.Equal(t, tt.want, DetectForge(GitRemote{Host: tt.host}, hosts))
		})
	}
	assert.Equal(t, ForgeUnknown, DetectForge(GitRemote{Host: "git.example.com"}, nil))
}

func TestRepositoryPlatformIDWithoutAForm(t *testing.T) {
	hosts := map[string]ForgeKind{
		"bitbucket.example.com": ForgeBitbucket,
		"tfs.example.com":       ForgeAzureDevOps,
	}
	// Synthetic: forges without an id form of their own, and unknown hosts.
	tests := []struct {
		remote string
		kind   ForgeKind
		want   string
	}{
		{"https://git.example.org/exampleorg/example-repo.git", ForgeUnknown, "//platformid.api.mondoo.app/runtime/terraform/domain/git.example.org/org/exampleorg/repo/example-repo"},
		{"git@codeberg.org:exampleorg/example-repo.git", ForgeUnknown, "//platformid.api.mondoo.app/runtime/terraform/domain/codeberg.org/org/exampleorg/repo/example-repo"},
		{"git@bitbucket.org:workspace/example-repo.git", ForgeBitbucket, "//platformid.api.mondoo.app/runtime/terraform/domain/bitbucket.org/org/workspace/repo/example-repo"},
		{"https://bitbucket.example.com/scm/proj/example-repo.git", ForgeBitbucket, "//platformid.api.mondoo.app/runtime/terraform/domain/bitbucket.example.com/org/scm/repo/example-repo"},
		{"https://tfs.example.com/tfs/collection/project/_git/example-repo", ForgeAzureDevOps, "//platformid.api.mondoo.app/runtime/terraform/domain/tfs.example.com/org/tfs/repo/example-repo"},
	}
	for _, tt := range tests {
		t.Run(tt.remote, func(t *testing.T) {
			r := mustParse(t, tt.remote)

			id, kind, err := RepositoryPlatformID(r, Options{ForgeHosts: hosts})
			assert.ErrorIs(t, err, ErrNoRepositoryForm)
			assert.Empty(t, id)
			assert.Equal(t, tt.kind, kind)

			id, kind, err = RepositoryPlatformID(r, Options{ForgeHosts: hosts, GenericRuntime: "terraform"})
			require.NoError(t, err)
			assert.Equal(t, tt.want, id)
			assert.Equal(t, tt.kind, kind)
		})
	}

	// Synthetic: the generic runtime does not replace a forge's own form.
	id, kind, err := RepositoryPlatformID(mustParse(t, "git@github.com:acme/app.git"), Options{GenericRuntime: "terraform"})
	require.NoError(t, err)
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/github/owner/acme/repository/app", id)
	assert.Equal(t, ForgeGitHub, kind)
}

// The generic form is the one the SDK's checkout detection and the ssh-url
// connection option already build.
func TestGenericRepositoryPlatformIDMatchesExistingDetectors(t *testing.T) {
	// Measured: the inputs of TestParseGitRemote in
	// providers-sdk/v1/plugin/git_checkout_test.go; the expectation is
	// plugin.GitCheckout.PlatformID on what plugin.ParseGitRemote returns.
	for _, raw := range []string{
		"https://github.com/exampleorg/example-repo.git",
		"https://github.com/exampleorg/example-repo.git/",
		"https://gitlab-ci-token:" + "s3cret@gitlab.example.com/exampleorg/example-repo.git",
		"ssh://git@github.com:22/exampleorg/example-repo.git",
		"git://github.com/exampleorg/example-repo.git",
		"git@github.com:exampleorg/example-repo.git",
		"https://gitlab.example.com/exampleorg/group/example-repo.git",
		"git@gitlab.example.com:exampleorg/group/example-repo.git",
		"https://dev.azure.com/exampleorg/project/_git/example-repo",
		// Synthetic: the host keeps its letter case in this form.
		"https://Git.Example.com:8443/ExampleOrg/Example-Repo.git",
	} {
		for _, runtime := range []string{"terraform", "dockerfile", "helm"} {
			host, org, repo, err := plugin.ParseGitRemote(raw)
			require.NoError(t, err, raw)
			want := plugin.GitCheckout{Host: host, Org: org, Repo: repo}.PlatformID(runtime)

			got, err := GenericRepositoryPlatformID(mustParse(t, raw), runtime)
			require.NoError(t, err, raw)
			assert.Equal(t, want, got, raw)
		}
	}

	// Measured: the inputs of TestParseGitSshUrl in utils/urlx/urlx_test.go,
	// put together the way providers/terraform/provider/detector.go does for
	// the ssh-url option.
	for _, raw := range []string{
		"git@github.com:mondoohq/lunalectric.git",
		"git@github.com:mondoohq/lunalectric",
		// Synthetic: a nested group, cut to first and last segment.
		"git@gitlab.example.com:exampleorg/group/example-repo.git",
	} {
		domain, org, repo, err := urlx.ParseGitSshUrl(raw)
		require.NoError(t, err, raw)
		want := "//platformid.api.mondoo.app/runtime/terraform/domain/" + domain + "/org/" + org + "/repo/" + repo

		got, err := GenericRepositoryPlatformID(mustParse(t, raw), "terraform")
		require.NoError(t, err, raw)
		assert.Equal(t, want, got, raw)
	}

	// Synthetic: a runtime that could break out of its segment.
	for _, runtime := range []string{"", "terra/form", "Terraform", "a b"} {
		_, err := GenericRepositoryPlatformID(mustParse(t, "git@github.com:acme/app.git"), runtime)
		assert.Error(t, err, runtime)
	}
}

func TestRepositoryPlatformIDRejects(t *testing.T) {
	hosts := map[string]ForgeKind{"git_hub.example.com": ForgeGitHub, "[2001:db8::1]": ForgeGitHub}
	// Synthetic: remotes that name no repository of their forge, and remotes
	// that were not built by the parser.
	tests := map[string]GitRemote{
		"zero value":                  {},
		"no host":                     {Segments: []string{"acme", "app"}},
		"one segment":                 {Host: "github.com", Segments: []string{"app"}},
		"empty segment":               {Host: "github.com", Segments: []string{"acme", ""}},
		"traversal":                   {Host: "gitlab.com", Segments: []string{"..", "app"}},
		"slash in a segment":          {Host: "gitlab.com", Segments: []string{"group", "a/b"}},
		"control character":           {Host: "gitlab.com", Segments: []string{"group", "a\nb"}},
		"slash in the host":           {Host: "github.com/x", Segments: []string{"acme", "app"}},
		"github with three segments":  {Host: "github.com", Segments: []string{"acme", "app", "extra"}},
		"ghe.com that is no dns name": {Host: "ten_ant.ghe.com", Segments: []string{"acme", "app"}},
		"mapped host, no dns name":    {Host: "git_hub.example.com", Segments: []string{"acme", "app"}},
		"mapped host, ip literal":     {Host: "[2001:db8::1]", Segments: []string{"acme", "app"}},
	}
	for name, r := range tests {
		t.Run(name, func(t *testing.T) {
			id, _, err := RepositoryPlatformID(r, Options{ForgeHosts: hosts, GenericRuntime: "terraform"})
			assert.ErrorIs(t, err, ErrMalformedRemote)
			assert.Empty(t, id)

		})
	}

	// Synthetic: the generic form runs the same checks on a remote built by hand.
	for _, name := range []string{"zero value", "no host", "one segment", "empty segment", "traversal", "slash in a segment", "control character", "slash in the host"} {
		_, err := GenericRepositoryPlatformID(tests[name], "terraform")
		assert.ErrorIs(t, err, ErrMalformedRemote, name)
	}
}
