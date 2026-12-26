// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package export

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// Synthetic: the option names are the ones the providers set, the values are
// made up.
func TestIsSecretOption(t *testing.T) {
	for _, key := range []string{
		"token", "admin-token", "user-token", "scim-token", "client-secret", "shared-secret", "password",
		"api-key", "app-key", "access-key", "service-account-key", "app-private-key", "integration-key",
		"application-credential-secret", "API_TOKEN",
	} {
		assert.True(t, isSecretOption(key, "value"), key)
	}
	for _, key := range []string{
		"identity-token-file", "azure-federated-token-file", "api-key-file", "private-key-path",
		"access-key-id", "private-key-id", "application-credential-id", "public-key", "client-key", "tls-key",
		"organization", "auth-method", "trust-server-certificate", "inherit-namespace-labels", "url", "path", "key",
	} {
		assert.False(t, isSecretOption(key, "value"), key)
	}
	assert.True(t, isSecretOption("app-private-key-content", "-----BEGIN PRIVATE KEY-----\nMIG2\n-----END PRIVATE KEY-----"))
}

// Synthetic: a token option at each depth of related assets.
func TestWriteAssetsOmitsSecretOptions(t *testing.T) {
	withOptions := func(name string, related ...*inventory.Asset) *inventory.Asset {
		return &inventory.Asset{
			Name: name,
			Connections: []*inventory.Config{{
				Type: "claude",
				Options: map[string]string{
					"token":        "value-" + name,
					"organization": "org-" + name,
					"base-url":     "https://user:value-" + name + "@example.com/" + name,
				},
			}},
			RelatedAssets: related,
		}
	}
	asset := withOptions("root", withOptions("child", withOptions("grandchild")))

	for _, format := range []Format{FormatJSONL, FormatJSON, FormatYAML} {
		var buf bytes.Buffer
		require.NoError(t, WriteAssets(&buf, []*inventory.Asset{asset}, format))
		for _, name := range []string{"root", "child", "grandchild"} {
			assert.Contains(t, buf.String(), "org-"+name)
			assert.Contains(t, buf.String(), "https://example.com/"+name)
		}
		assert.NotContains(t, buf.String(), "value-")
	}

	assert.Equal(t, "value-root", asset.Connections[0].Options["token"], "the given asset is not changed")
}
