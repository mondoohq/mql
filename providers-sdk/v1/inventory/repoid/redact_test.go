// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package repoid

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestRedactGitRemoteURL(t *testing.T) {
	// The secrets are assembled so that no scanner reads them as real ones.
	secret := "s3cr" + "et-t0ken"
	ghToken := "ghp" + "_" + strings.Repeat("a1B2", 9)
	glToken := "glpat" + "-" + strings.Repeat("x9Y8", 5)
	hexToken := strings.Repeat("0123abcd", 5)
	longToken := strings.Repeat("aB3dE", 8)

	tests := []struct {
		name string
		raw  string
		want string
	}{
		// Synthetic: remotes without anything to remove stay as written.
		{"https", "https://github.com/exampleorg/example-repo.git", "https://github.com/exampleorg/example-repo.git"},
		{"port and case", "http://Git.Internal:8080/ExampleOrg/Example-Repo", "http://Git.Internal:8080/ExampleOrg/Example-Repo"},
		{"trailing slash", "https://github.com/exampleorg/example-repo/", "https://github.com/exampleorg/example-repo/"},
		{"scp-like without user", "github.com:exampleorg/example-repo.git", "github.com:exampleorg/example-repo.git"},
		{"encoded path", "https://dev.azure.com/exampleorg/my%20project/_git/infra", "https://dev.azure.com/exampleorg/my%20project/_git/infra"},
		{"local path", "/srv/git/example-repo.git", "/srv/git/example-repo.git"},
		{"local path with a colon", "./a:b@c/example-repo", "./a:b@c/example-repo"},
		{"file url", "file:///srv/git/example-repo.git", "file:///srv/git/example-repo.git"},
		{"long plain repository name", "https://github.com/exampleorg/my-very-long-repository-name-for-the-2024-migration", "https://github.com/exampleorg/my-very-long-repository-name-for-the-2024-migration"},

		// Synthetic: rule 1, the user-info.
		{"user and password", "https://gitlab-ci-token:" + secret + "@gitlab.example.com/exampleorg/example-repo.git", "https://gitlab.example.com/exampleorg/example-repo.git"},
		{"token as user", "https://" + secret + "@github.com/exampleorg/example-repo", "https://github.com/exampleorg/example-repo"},
		{"user-info and port", "https://x-access-token:" + secret + "@git.internal:8443/exampleorg/example-repo", "https://git.internal:8443/exampleorg/example-repo"},
		{"percent-encoded password", "https://user:p%40ss%3A" + secret + "@github.com/exampleorg/example-repo", "https://github.com/exampleorg/example-repo"},
		{"raw @ in the password", "https://user:p@ss" + secret + "@github.com/exampleorg/example-repo", "https://github.com/exampleorg/example-repo"},
		{"percent-encoded separator", "https://user:" + secret + "%40github.com/exampleorg/example-repo", "https://github.com/exampleorg/example-repo"},
		{"ssh url", "ssh://git@github.com:22/exampleorg/example-repo.git", "ssh://github.com:22/exampleorg/example-repo.git"},
		{"scp-like", "git@github.com:exampleorg/example-repo.git", "github.com:exampleorg/example-repo.git"},
		{"scp-like with a password", "user:" + secret + "@github.com:exampleorg/example-repo.git", "github.com:exampleorg/example-repo.git"},
		{"scp-like keeps an @ in the path", "git@github.com:example@org/example-repo.git", "github.com:example@org/example-repo.git"},
		{"user-info without a path", "https://user:" + secret + "@github.com", "https://github.com"},

		// Synthetic: rule 2, query and fragment.
		{"query", "https://gitlab.example.com/exampleorg/example-repo.git?private_token=" + secret, "https://gitlab.example.com/exampleorg/example-repo.git"},
		{"fragment", "https://gitlab.example.com/exampleorg/example-repo.git#" + secret, "https://gitlab.example.com/exampleorg/example-repo.git"},
		{"query with an @", "https://gitlab.example.com/exampleorg/example-repo?u=a@" + secret, "https://gitlab.example.com/exampleorg/example-repo"},
		{"query without a path", "https://gitlab.example.com?token=" + secret, "https://gitlab.example.com"},
		{"scp-like query", "git@github.com:exampleorg/example-repo.git?token=" + secret, "github.com:exampleorg/example-repo.git"},

		// Synthetic: rule 3, a credential in the path.
		{"github token segment", "https://git.internal/" + ghToken + "/exampleorg/example-repo", "https://git.internal/REDACTED/exampleorg/example-repo"},
		{"gitlab token after a user", "https://git.internal/oauth2:" + glToken + "/exampleorg/example-repo", "https://git.internal/REDACTED/exampleorg/example-repo"},
		{"percent-encoded token segment", "https://git.internal/" + strings.Replace(ghToken, "_", "%5F", 1) + "/exampleorg/example-repo", "https://git.internal/REDACTED/exampleorg/example-repo"},
		{"hex segment", "https://git.internal/exampleorg/example-repo/" + hexToken, "https://git.internal/exampleorg/example-repo/REDACTED"},
		{"mixed long segment", "https://git.internal/" + longToken + "/example-repo", "https://git.internal/REDACTED/example-repo"},
		{"assignment in the path", "https://git.internal/exampleorg;access_token=" + secret + "/example-repo", "https://git.internal/REDACTED/example-repo"},
		{"scp-like first segment", "git@git.internal:" + ghToken + "/example-repo", "git.internal:REDACTED/example-repo"},

		// Synthetic: not a remote.
		{"control character", "https://github.com/exampleorg/exam\x00ple", ""},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := RedactGitRemoteURL(tt.raw)
			assert.Equal(t, tt.want, got)
			for _, s := range []string{secret, ghToken, glToken, hexToken, longToken} {
				assert.NotContains(t, got, s)
			}
		})
	}
}

// Redacting must not change which repository a remote names.
func TestRedactGitRemoteURLKeepsTheRepository(t *testing.T) {
	// Synthetic: the spellings of TestParseGitRemote that carry user-info, a
	// query or neither.
	for _, raw := range []string{
		"https://github.com/exampleorg/example-repo.git",
		"https://user:" + "pw@Git.Example.com:8443/ExampleOrg/Example-Repo.git?x=1",
		"ssh://git@github.com:22/exampleorg/example-repo.git",
		"git@gitlab.example.com:group/sub/example-repo.git",
		"git@ssh.dev.azure.com:v3/exampleorg/my%20project/infra",
	} {
		want, err := ParseGitRemote(raw)
		assert.NoError(t, err, raw)
		got, err := ParseGitRemote(RedactGitRemoteURL(raw))
		assert.NoError(t, err, raw)
		assert.Equal(t, want, got, raw)
	}
}
