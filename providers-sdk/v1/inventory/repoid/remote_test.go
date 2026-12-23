// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package repoid

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestParseGitRemote(t *testing.T) {
	tests := []struct {
		raw  string
		want GitRemote
	}{
		// Synthetic: every spelling git accepts for one repository; no target showed these.
		{"https://github.com/exampleorg/example-repo.git", GitRemote{Scheme: "https", Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		{"https://github.com/exampleorg/example-repo", GitRemote{Scheme: "https", Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		{"  https://github.com/exampleorg/example-repo.git/\n", GitRemote{Scheme: "https", Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		{"HTTPS://github.com/exampleorg/example-repo", GitRemote{Scheme: "https", Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		{"http://git.internal:8080/exampleorg/example-repo.git", GitRemote{Scheme: "http", Host: "git.internal", Port: "8080", Segments: []string{"exampleorg", "example-repo"}}},
		{"ssh://git@github.com:22/exampleorg/example-repo.git", GitRemote{Scheme: "ssh", Host: "github.com", Port: "22", Segments: []string{"exampleorg", "example-repo"}}},
		{"git+ssh://git@github.com/exampleorg/example-repo.git", GitRemote{Scheme: "git+ssh", Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		{"git://github.com/exampleorg/example-repo.git", GitRemote{Scheme: "git", Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		{"git@github.com:exampleorg/example-repo.git", GitRemote{Scheme: "ssh", SCPLike: true, Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		{"github.com:exampleorg/example-repo", GitRemote{Scheme: "ssh", SCPLike: true, Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		{"git@github.com:/exampleorg/example-repo.git", GitRemote{Scheme: "ssh", SCPLike: true, Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		{"git@git.internal:2222:exampleorg/example-repo.git", GitRemote{Scheme: "ssh", SCPLike: true, Host: "git.internal", Port: "2222", Segments: []string{"exampleorg", "example-repo"}}},
		// Synthetic: the host keeps its letter case, the path too.
		{"https://GitHub.Example.com/ExampleOrg/Example-Repo.git", GitRemote{Scheme: "https", Host: "GitHub.Example.com", Segments: []string{"ExampleOrg", "Example-Repo"}}},
		// Synthetic: only one ".git" is a suffix, and only on the last segment.
		{"https://github.com/exampleorg.git/example-repo.git.git", GitRemote{Scheme: "https", Host: "github.com", Segments: []string{"exampleorg.git", "example-repo.git"}}},
		// Synthetic: nested GitLab groups keep every segment.
		{"https://gitlab.example.com/group/sub/subsub/example-repo.git", GitRemote{Scheme: "https", Host: "gitlab.example.com", Segments: []string{"group", "sub", "subsub", "example-repo"}}},
		{"git@gitlab.example.com:group/sub/example-repo.git", GitRemote{Scheme: "ssh", SCPLike: true, Host: "gitlab.example.com", Segments: []string{"group", "sub", "example-repo"}}},
		// Synthetic: query and fragment are not part of the path.
		{"https://github.com/exampleorg/example-repo.git?ref=main#readme", GitRemote{Scheme: "https", Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		{"git@github.com:exampleorg/example-repo.git?ref=main", GitRemote{Scheme: "ssh", SCPLike: true, Host: "github.com", Segments: []string{"exampleorg", "example-repo"}}},
		// Synthetic: a URL path is percent-decoded, an scp-like path is literal.
		{"https://dev.azure.com/exampleorg/my%20project/_git/infra", GitRemote{Scheme: "https", Host: "dev.azure.com", Segments: []string{"exampleorg", "my project", "_git", "infra"}}},
		{"git@ssh.dev.azure.com:v3/exampleorg/my%20project/infra", GitRemote{Scheme: "ssh", SCPLike: true, Host: "ssh.dev.azure.com", Segments: []string{"v3", "exampleorg", "my%20project", "infra"}}},
		// Synthetic: an IPv6 host keeps its brackets.
		{"ssh://git@[2001:db8::1]:2222/exampleorg/example-repo.git", GitRemote{Scheme: "ssh", Host: "[2001:db8::1]", Port: "2222", Segments: []string{"exampleorg", "example-repo"}}},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			got, err := ParseGitRemote(tt.raw)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestParseGitRemoteDropsCredentials(t *testing.T) {
	// Synthetic: user name, password and token forms of a CI remote; the
	// secret is assembled so that no scanner reads it as a real one.
	secret := "s3cr" + "et-t0ken"
	for _, raw := range []string{
		"https://gitlab-ci-token:" + secret + "@gitlab.example.com/exampleorg/example-repo.git",
		"https://" + secret + "@gitlab.example.com/exampleorg/example-repo.git",
		"https://user:p%40" + secret + "@gitlab.example.com/exampleorg/example-repo.git",
		"ssh://" + secret + "@gitlab.example.com:22/exampleorg/example-repo.git",
		secret + "@gitlab.example.com:exampleorg/example-repo.git",
		"https://gitlab.example.com/exampleorg/example-repo.git?private_token=" + secret,
		"https://gitlab.example.com/exampleorg/example-repo.git#" + secret,
	} {
		t.Run(raw, func(t *testing.T) {
			got, err := ParseGitRemote(raw)
			require.NoError(t, err)
			assert.Equal(t, "gitlab.example.com", got.Host)
			assert.Equal(t, []string{"exampleorg", "example-repo"}, got.Segments)
			assert.NotContains(t, fmt.Sprintf("%+v", got), secret)
		})
	}

	// Synthetic: a URL that does not parse must not come back in the error.
	_, err := ParseGitRemote("https://user:" + secret + "@host:notaport/exampleorg/example-repo")
	require.ErrorIs(t, err, ErrMalformedRemote)
	assert.NotContains(t, err.Error(), secret)
}

func TestParseGitRemoteRejects(t *testing.T) {
	// Synthetic: strings that are not the remote of a repository on a host.
	for name, raw := range map[string]string{
		"empty":                      "",
		"blank":                      "   ",
		"bare host":                  "github.com",
		"absolute path":              "/srv/git/example-repo.git",
		"relative path":              "./exampleorg/example-repo",
		"relative path with a colon": "./example:org/example-repo",
		"windows drive":              "C:/src/exampleorg/example-repo",
		"windows drive backslash":    `C:\src\example-repo`,
		"file url":                   "file:///srv/git/exampleorg/example-repo.git",
		"unknown scheme":             "javascript://github.com/exampleorg/example-repo",
		"no host":                    "https:///exampleorg/example-repo",
		"no path":                    "https://github.com/",
		"owner only":                 "https://github.com/onlyorg",
		"scp-like, name only":        "git@github.com:example-repo.git",
		"empty owner":                "https://github.com//example-repo",
		"empty middle segment":       "https://gitlab.example.com/group//example-repo",
		"name is only the suffix":    "https://github.com/exampleorg/.git",
		"traversal":                  "https://github.com/exampleorg/../example-repo",
		"traversal, scp-like":        "git@github.com:../../etc/passwd",
		"traversal, encoded":         "https://github.com/exampleorg/%2e%2e/example-repo",
		"dot segment":                "https://github.com/./example-repo",
		"encoded slash":              "https://github.com/exampleorg/example%2Frepo",
		"encoded backslash":          "https://github.com/exampleorg/example%5Crepo",
		"encoded newline":            "https://github.com/exampleorg/example%0Arepo",
		"encoded nul":                "https://github.com/exampleorg/example-repo%00",
		"newline":                    "https://github.com/exampleorg/exam\nple-repo",
		"tab in scp-like":            "git@github.com:exampleorg/exam\tple-repo",
		"bad escape":                 "https://github.com/exampleorg/example%zzrepo",
		"space in scp-like host":     "git hub.com:exampleorg/example-repo",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := ParseGitRemote(raw)
			require.ErrorIs(t, err, ErrMalformedRemote)
			assert.Equal(t, GitRemote{}, got)
		})
	}
}

// The parser reads host, first and last segment the way the SDK's existing
// remote parser does, which the generic id form is built from.
func TestParseGitRemoteAgreesWithPluginParser(t *testing.T) {
	// Measured: the inputs of TestParseGitRemote in
	// providers-sdk/v1/plugin/git_checkout_test.go; the expectation is what
	// plugin.ParseGitRemote returns for each.
	for _, raw := range []string{
		"https://github.com/exampleorg/example-repo.git",
		"https://github.com/exampleorg/example-repo",
		"https://github.com/exampleorg/example-repo.git/",
		"https://gitlab-ci-token:" + "s3cret@gitlab.example.com/exampleorg/example-repo.git",
		"ssh://git@github.com:22/exampleorg/example-repo.git",
		"git://github.com/exampleorg/example-repo.git",
		"git@github.com:exampleorg/example-repo.git",
		"https://gitlab.example.com/exampleorg/group/example-repo.git",
		"git@gitlab.example.com:exampleorg/group/example-repo.git",
		"https://dev.azure.com/exampleorg/project/_git/example-repo",
		// Synthetic: letter case, a port and a query, which that test does not hold.
		"https://Git.Example.com:8443/ExampleOrg/Example-Repo.git?x=1",
	} {
		t.Run(raw, func(t *testing.T) {
			domain, org, repo, err := plugin.ParseGitRemote(raw)
			require.NoError(t, err)
			got, err := ParseGitRemote(raw)
			require.NoError(t, err)
			assert.Equal(t, domain, got.Host)
			assert.Equal(t, org, got.Segments[0])
			assert.Equal(t, repo, got.Segments[len(got.Segments)-1])
		})
	}
	// Measured: the rejected inputs of the same test.
	for _, bad := range []string{"", "github.com", "/srv/git/example-repo.git", "https://github.com/", "https://github.com/onlyorg", "git@github.com:example-repo.git"} {
		_, _, _, pluginErr := plugin.ParseGitRemote(bad)
		require.Error(t, pluginErr, bad)
		_, err := ParseGitRemote(bad)
		assert.Error(t, err, bad)
	}
}
