// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package pnpmlock

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.mondoo.com/mql/providers/os/resources/languages"
)

func TestScopeOf(t *testing.T) {
	// An explicit dev flag always wins.
	assert.Equal(t, languages.PackageScopeDev, scopeOf(pnpmPackageEntry{Dev: true}, 6.0))
	assert.Equal(t, languages.PackageScopeDev, scopeOf(pnpmPackageEntry{Dev: true}, 9.0))
	// v5/v6 set dev:true on dev packages, so a flag-less entry is genuinely prod.
	assert.Equal(t, languages.PackageScopeProd, scopeOf(pnpmPackageEntry{}, 6.0))
	// v9 carries no per-entry dev flag, so a flag-less entry is unknown — not prod
	// (mislabeling a dev-only package as production is worse than leaving it blank).
	assert.Equal(t, "", scopeOf(pnpmPackageEntry{}, 9.0))
}

func TestParseAtSeparatedKey(t *testing.T) {
	tests := []struct {
		name, key, wantName, wantVer string
		ok                           bool
	}{
		// Synthetic: the ordinary registry shapes.
		{"plain", "express@4.18.2", "express", "4.18.2", true},
		{"scoped", "@types/node@20.10.0", "@types/node", "20.10.0", true},
		{"peer suffix", "react-dom@18.2.0(react@18.2.0)", "react-dom", "18.2.0", true},
		// Synthetic: a v6 underscore peer suffix holds an "@" of its own, so
		// a last-"@" split made the name "react-dom@18.2.0_react".
		{"v6 underscore peer suffix", "react-dom@18.2.0_react@18.2.0", "react-dom", "18.2.0", true},
		// Measured: bun 299bb1ca v9-git-urls-and-orphan/pnpm-lock.yaml.
		{"git ssh", "a@git+ssh://git@example.com:2222/org/a.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"a", "git+ssh://git@example.com:2222/org/a.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", true},
		// Synthetic: a scoped package resolved from a tarball URL.
		{"scoped tarball", "@scope/pkg@https://codeload.github.com/o/r/tar.gz/abc",
			"@scope/pkg", "https://codeload.github.com/o/r/tar.gz/abc", true},
		// Synthetic: no version at all.
		{"no separator", "express", "", "", false},
		{"bare scope", "@types", "", "", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			name, ver, ok := parseAtSeparatedKey(tt.key)
			assert.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.wantName, name)
			assert.Equal(t, tt.wantVer, ver)
		})
	}
}

func TestSourceQualifiers(t *testing.T) {
	// Synthetic: a tarball resolution with a pre-signed URL keeps the location
	// and loses the signature.
	q := sourceQualifiers(pnpmResolution{Tarball: "https://example.com/p.tgz?sig=secret"}, "")
	assert.Equal(t, "https://example.com/p.tgz", q.Map()["download_url"])

	// Synthetic: a local path names the build machine, not a source.
	assert.Nil(t, sourceQualifiers(pnpmResolution{}, "file:../local"))

	// Synthetic: a git key whose entry carries no repo falls back to the key.
	q = sourceQualifiers(pnpmResolution{}, "git+https://u:p@github.com/o/r.git#c0ffee")
	assert.Equal(t, "git+https://github.com/o/r.git@c0ffee", q.Map()["vcs_url"])
}
