// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package swift

import (
	"testing"

	"github.com/package-url/packageurl-go"
	"github.com/stretchr/testify/assert"
)

func TestNewSpmPackageUrl(t *testing.T) {
	tests := []struct {
		name, location, version, want string
		revision                      string
	}{
		// Measured: openclaw 9413b3f2 apps/macos/Package.resolved, 2026-12-10.
		{name: "https with .git", location: "https://github.com/openclaw/AXorcist.git", version: "0.2.2",
			want: "pkg:swift/github.com/openclaw/AXorcist@0.2.2"},
		// Synthetic: the example the ADR gives.
		{name: "swiftlang", location: "https://github.com/swiftlang/swift-cmark.git", version: "0.6.0",
			want: "pkg:swift/github.com/swiftlang/swift-cmark@0.6.0"},
		// Synthetic: a location with no .git suffix.
		{name: "no .git", location: "https://gitlab.com/group/sub/repo", version: "1.0.0",
			want: "pkg:swift/gitlab.com/group/sub/repo@1.0.0"},
		// Synthetic: scp-like git syntax.
		{name: "scp-like", location: "git@github.com:owner/repo.git", version: "2.0.0",
			want: "pkg:swift/github.com/owner/repo@2.0.0"},
		// Synthetic: userinfo never reaches the purl.
		{name: "token", location: "https://TOKEN:x-oauth-basic@github.com/owner/repo.git", version: "1.0.0",
			want: "pkg:swift/github.com/owner/repo@1.0.0"},
		// Measured: openclaw 9413b3f2 apps/macos-mlx-tts/Package.resolved,
		// 2026-12-10: a pin with a revision and no version.
		{name: "revision pin", location: "https://github.com/Neywa-Labs/mlx-audio-swift",
			revision: "ff174ab2e961aa7516dedecf273be54c24b6426d",
			want:     "pkg:swift/github.com/Neywa-Labs/mlx-audio-swift?vcs_url=git%2Bhttps:%2F%2Fgithub.com%2FNeywa-Labs%2Fmlx-audio-swift%40ff174ab2e961aa7516dedecf273be54c24b6426d"},
		// Synthetic: a version wins; the revision adds nothing to the purl.
		{name: "version and revision", location: "https://github.com/owner/repo.git", version: "1.0.0",
			revision: "abc", want: "pkg:swift/github.com/owner/repo@1.0.0"},
		// Synthetic: no remote repository, no purl.
		{name: "local path", location: "/Users/dev/src/localdep", version: "1.0.0", want: ""},
		{name: "file URL", location: "file:///Users/dev/src/localdep", version: "1.0.0", want: ""},
		{name: "host only", location: "https://github.com", version: "1.0.0", want: ""},
		{name: "empty", location: "", version: "1.0.0", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := NewSpmPackageUrl(tt.location, tt.version, tt.revision)
			assert.Equal(t, tt.want, got)
			if got != "" {
				p, err := packageurl.FromString(got)
				assert.NoError(t, err)
				assert.NotEmpty(t, p.Namespace)
			}
		})
	}
}
