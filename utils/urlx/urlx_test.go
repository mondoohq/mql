// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package urlx

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseGitSshUrl(t *testing.T) {
	tests := []struct {
		url      string
		provider string
		org      string
		repo     string
	}{
		{"git@github.com:mondoohq/lunalectric.git", "github.com", "mondoohq", "lunalectric"},
		{"git@github.com:mondoohq/lunalectric", "github.com", "mondoohq", "lunalectric"},
	}

	for i := range tests {
		cur := tests[i]
		t.Run(cur.url, func(t *testing.T) {
			a, b, c, err := ParseGitSshUrl(cur.url)
			require.NoError(t, err)
			assert.Equal(t, cur.provider, a)
			assert.Equal(t, cur.org, b)
			assert.Equal(t, cur.repo, c)
		})
	}
}

// Synthetic: URL shapes with and without user information; no target showed this.
func TestWithoutUserinfo(t *testing.T) {
	for in, want := range map[string]string{
		"":                                  "",
		"https://example.com/a@b":           "https://example.com/a@b",
		"https://user:pw@example.com/repo":  "https://example.com/repo",
		"HTTPS://tok@example.com:8443/repo": "HTTPS://example.com:8443/repo",
		"https://user:p@ss%2@example.com":   "https://example.com",
		"git+https://tok@example.com/repo":  "git+https://example.com/repo",
		"https://a.com/1,https://u:pw@b.com/2 https://t@c.com": "https://a.com/1,https://b.com/2 https://c.com",
		"https://example.com?next=a@b":                         "https://example.com?next=a@b",
		"ssh://git@example.com/repo":                           "ssh://git@example.com/repo",
		"ssh://git:pw@example.com/repo":                        "ssh://git@example.com/repo",
		"redis://:pw@example.com":                              "redis://example.com",
		"git@github.com:mondoohq/lunalectric.git":              "git@github.com:mondoohq/lunalectric.git",
	} {
		assert.Equal(t, want, WithoutUserinfo(in), in)
	}
}
