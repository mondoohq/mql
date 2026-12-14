// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package containerid

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCopyProvenanceLabels(t *testing.T) {
	asset := map[string]string{"docker.io/digests": "ghcr.io/acme/app@sha256:267c66a9ac7f"}
	CopyProvenanceLabels(asset, map[string]string{
		"org.opencontainers.image.source":   "https://github.com/acme/app",
		"org.opencontainers.image.revision": " cf5376706009 ",
		"org.opencontainers.image.url":      "",
		"maintainer":                        "someone",
	})
	assert.Equal(t, map[string]string{
		"docker.io/digests":                 "ghcr.io/acme/app@sha256:267c66a9ac7f",
		"org.opencontainers.image.source":   "https://github.com/acme/app",
		"org.opencontainers.image.revision": "cf5376706009",
	}, asset)

	// The label-schema spelling is kept as is.
	asset = map[string]string{}
	CopyProvenanceLabels(asset, map[string]string{"org.label-schema.vcs-url": "https://gitlab.com/acme/app"})
	assert.Equal(t, map[string]string{"org.label-schema.vcs-url": "https://gitlab.com/acme/app"}, asset)

	// Nothing to copy into, or nothing to copy.
	assert.NotPanics(t, func() { CopyProvenanceLabels(nil, map[string]string{"org.opencontainers.image.source": "x"}) })
	asset = map[string]string{}
	CopyProvenanceLabels(asset, nil)
	assert.Empty(t, asset)
}
