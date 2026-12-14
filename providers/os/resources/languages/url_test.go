// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package languages

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestScrubURL(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		// Measured: bun 299bb1ca, test/cli/install/migration/pnpm/
		// v9-git-urls-and-orphan/pnpm-lock.yaml, read 2026-12-10, with the
		// TOKEN:x-oauth-basic userinfo shortened to TOKEN.
		{
			"https git URL with a token",
			"git+https://TOKEN@github.com/foo/bar.git#bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			"git+https://github.com/foo/bar.git#bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		},
		{
			"ssh git URL with a user name and a port",
			"git+ssh://git@example.com:2222/org/a.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			"git+ssh://example.com:2222/org/a.git#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
		// Synthetic: a pre-signed S3 URL in the form AWS documents; no
		// target showed one.
		{
			"pre-signed object storage URL",
			"https://bucket.s3.amazonaws.com/pkg.tgz?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIDEXAMPLE&X-Amz-Signature=deadbeef",
			"https://bucket.s3.amazonaws.com/pkg.tgz?X-Amz-Algorithm=AWS4-HMAC-SHA256",
		},
		// Synthetic: a registry tarball, which has nothing to remove.
		{
			"plain tarball URL",
			"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
			"https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",
		},
		// Synthetic: scp-like git syntax is not a URL and cannot be scrubbed.
		{"scp-like git address", "git@github.com:foo/bar.git", ""},
		// Synthetic: no scheme is not a URL either.
		{"no scheme", "github.com/foo/bar", ""},
		{"empty", "", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, ScrubURL(tt.in))
		})
	}
}
