// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package export

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

// Synthetic: credentials at each depth of related assets.
func TestWriteAssetsOmitsCredentials(t *testing.T) {
	withCredential := func(name string, related ...*inventory.Asset) *inventory.Asset {
		return &inventory.Asset{
			Name: name,
			Connections: []*inventory.Config{{
				Type:        "gcp",
				Credentials: []*vault.Credential{{Type: vault.CredentialType_password, User: "user-" + name}},
			}},
			RelatedAssets: related,
		}
	}
	asset := withCredential("root", withCredential("child", withCredential("grandchild")), nil)

	for _, format := range []Format{FormatJSONL, FormatJSON, FormatYAML} {
		var buf bytes.Buffer
		require.NoError(t, WriteAssets(&buf, []*inventory.Asset{asset}, format))
		assert.Contains(t, buf.String(), "grandchild")
		assert.NotContains(t, buf.String(), "user-")
	}

	assert.Len(t, asset.RelatedAssets[0].Connections[0].Credentials, 1, "the given asset is not changed")
}
