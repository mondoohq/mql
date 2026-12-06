// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package image

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestEngineImageRef(t *testing.T) {
	tests := []struct {
		name string
		ref  string
		want string
	}{
		{
			// Measured: Docker 29.10.1 with the containerd image store, 2026-12-06.
			// `docker save 1d04200c…` is refused as an invalid repository name,
			// `docker save sha256:1d04200c…` saves debian:12.
			name: "image ID without prefix",
			ref:  "1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75",
			want: "sha256:1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75",
		},
		{
			// Measured: Docker 29.10.1 with the classic overlay2 store,
			// 2026-12-06. Inspect's Id for debian:12, the form discovery hands
			// over; `docker save` accepts it on both stores.
			name: "image ID with prefix",
			ref:  "sha256:a36824f1b4c6892ddfeb448726ace7f338ee14b4113288ecc813e266370d5c90",
			want: "sha256:a36824f1b4c6892ddfeb448726ace7f338ee14b4113288ecc813e266370d5c90",
		},
		{
			name: "name and tag",
			ref:  "debian:12",
			want: "debian:12",
		},
		{
			// Synthetic: a repository may be named with 64 hex characters as long
			// as a tag follows; only the bare string is an ID.
			name: "hex repository with tag",
			ref:  "1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75:latest",
			want: "1d04200c2ece1d4d75a2a6f8e11ebce7d86a2ae28b34bb2c9cbb3ee9f4953e75:latest",
		},
		{
			// Synthetic: a short ID is resolved by the engine as given.
			name: "short ID",
			ref:  "1d04200c2ece",
			want: "1d04200c2ece",
		},
		{
			// Synthetic: uppercase is not a digest the engine produces.
			name: "uppercase hex",
			ref:  "1D04200C2ECE1D4D75A2A6F8E11EBCE7D86A2AE28B34BB2C9CBB3EE9F4953E75",
			want: "1D04200C2ECE1D4D75A2A6F8E11EBCE7D86A2AE28B34BB2C9CBB3EE9F4953E75",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, engineImageRef(tt.ref))
		})
	}
}
