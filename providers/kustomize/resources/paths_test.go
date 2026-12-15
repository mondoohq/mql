// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Synthetic: references in the forms krusty's git URL parser accepts are
// remote; local paths, including ones with "@" or ":" past the start, are not.
func TestIsRemoteRoot(t *testing.T) {
	for ref, want := range map[string]bool{
		"https://github.com/org/repo//deploy?ref=v1": true,
		"ssh://git@example.com/org/repo.git":         true,
		"file:///srv/repo.git":                       true,
		"git::https://example.com/org/repo":          true,
		"github.com/org/repo//deploy?ref=v1":         true,
		"GitHub.com:org/repo":                        true,
		"git@example.com:org/repo.git":               true,
		"../base":                                    false,
		"overlays/prod":                              false,
		"deploy.yaml":                                false,
		"dir/user@host":                              false,
		"9user@host:repo":                            false,
		"github.company/org":                         false,
	} {
		assert.Equal(t, want, isRemoteRoot(ref), ref)
	}
}

// Synthetic: only references with a URL scheme are remote files.
func TestIsRemoteFile(t *testing.T) {
	assert.True(t, isRemoteFile("https://example.com/p.yaml"))
	assert.True(t, isRemoteFile("key=http://example.com/f"))
	assert.False(t, isRemoteFile("patches/p.yaml"))
	assert.False(t, isRemoteFile("git@example.com:org/repo"))
}
