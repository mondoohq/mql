// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

func TestSpacesBucketHost(t *testing.T) {
	assert.Equal(t, "static-assets.nyc3.digitaloceanspaces.com", spacesBucketHost("static-assets", "nyc3"))
	assert.Equal(t, "", spacesBucketHost("", "nyc3"))
	assert.Equal(t, "", spacesBucketHost("static-assets", ""))
}

// Synthetic: CDN origins in the shape the CDN API documents and variants of
// it; no live account showed this.
func TestCdnOriginIsBucket(t *testing.T) {
	cases := []struct {
		name   string
		origin string
		want   bool
	}{
		{"bare host", "static-assets.nyc3.digitaloceanspaces.com", true},
		{"upper case", "Static-Assets.NYC3.digitaloceanspaces.com", true},
		{"with scheme and slash", "https://static-assets.nyc3.digitaloceanspaces.com/", true},
		{"trailing dot", "static-assets.nyc3.digitaloceanspaces.com.", true},
		{"other region", "static-assets.sfo3.digitaloceanspaces.com", false},
		{"other bucket", "static.nyc3.digitaloceanspaces.com", false},
		{"bucket name as prefix", "static-assets-old.nyc3.digitaloceanspaces.com", false},
		{"empty", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			assert.Equal(t, c.want, cdnOriginIsBucket(c.origin, "static-assets", "nyc3"))
		})
	}
	assert.False(t, cdnOriginIsBucket("", "", ""))
}

func TestSpacesBucketsWithoutCredentialsIsNull(t *testing.T) {
	do := &mqlDigitalocean{MqlRuntime: &plugin.Runtime{Connection: &connection.DigitaloceanConnection{}}}
	buckets := do.GetSpacesBuckets()
	require.NoError(t, buckets.Error)
	assert.True(t, buckets.IsNull(), "an account whose buckets were not listed must not report that it has none")
}
