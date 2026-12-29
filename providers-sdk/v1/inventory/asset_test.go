// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package inventory

import (
	"bytes"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAddMondooLabels(t *testing.T) {
	asset := &Asset{
		Labels: map[string]string{
			"foo": "bar",
		},
	}

	rootAsset := &Asset{
		Labels: map[string]string{
			"k8s.mondoo.com/test": "val",
			"mondoo.com/sample":   "example",
			"random":              "random-val",
		},
	}

	asset.AddMondooLabels(rootAsset)
	assert.Equal(
		t,
		asset.Labels,
		map[string]string{
			"foo":                 "bar",
			"k8s.mondoo.com/test": "val",
			"mondoo.com/sample":   "example",
		})
}

func TestAddAnnotations(t *testing.T) {
	t.Run("AddAnnotations", func(t *testing.T) {
		asset := &Asset{
			Labels: map[string]string{
				"foo": "bar",
			},
		}
		asset.AddAnnotations(map[string]string{})
		assert.Equal(t, map[string]string(nil), asset.Annotations)
	})

	t.Run("test nil", func(t *testing.T) {
		asset := &Asset{
			Labels: map[string]string{
				"foo": "bar",
			},
		}
		asset.AddAnnotations(nil)
		assert.Equal(t, map[string]string(nil), asset.Annotations)
	})

	t.Run("test merge", func(t *testing.T) {
		asset := &Asset{
			Annotations: map[string]string{
				"foo": "bar",
			},
		}
		asset.AddAnnotations(map[string]string{
			"fruit": "banana",
		})
		assert.Equal(t, map[string]string{
			"foo":   "bar",
			"fruit": "banana",
		}, asset.Annotations)
	})

	t.Run("test overwrite", func(t *testing.T) {
		asset := &Asset{
			Annotations: map[string]string{
				"foo": "bar",
			},
		}
		asset.AddAnnotations(map[string]string{
			"foo": "not-bar",
		})
		assert.Equal(t, map[string]string{
			"foo": "not-bar",
		}, asset.Annotations)
	})

	t.Run("trims keys and values from a multi-line flag", func(t *testing.T) {
		asset := &Asset{}
		// --annotation "APP=web,\nGIT_PR=112 ,\nENV= prod\n" splits on commas
		// into these entries.
		asset.AddAnnotations(map[string]string{
			"APP":      "web",
			"\nGIT_PR": "112 ",
			"\nENV":    " prod\n",
			"\n":       "",
		})
		assert.Equal(t, map[string]string{
			"APP":    "web",
			"GIT_PR": "112",
			"ENV":    "prod",
		}, asset.Annotations)
	})
}

func TestAssetCategoryUnmarshalJSON(t *testing.T) {
	// swap the global logger so we can assert on the deprecation warning
	withCapturedLog := func(t *testing.T, f func()) string {
		t.Helper()
		var buf bytes.Buffer
		orig := log.Logger
		log.Logger = zerolog.New(&buf)
		defer func() { log.Logger = orig }()
		f()
		return buf.String()
	}

	t.Run("deprecated fleet still resolves and warns", func(t *testing.T) {
		var c AssetCategory
		out := withCapturedLog(t, func() {
			require.NoError(t, c.UnmarshalJSON([]byte(`"fleet"`)))
		})
		assert.Equal(t, AssetCategory_CATEGORY_INVENTORY, c)
		assert.Contains(t, out, "deprecated asset category")
		assert.Contains(t, out, `"category":"fleet"`)
		assert.Contains(t, out, `"use":"inventory"`)
	})

	t.Run("fleet warns even when padded", func(t *testing.T) {
		var c AssetCategory
		out := withCapturedLog(t, func() {
			require.NoError(t, c.UnmarshalJSON([]byte(`"  fleet  "`)))
		})
		assert.Equal(t, AssetCategory_CATEGORY_INVENTORY, c)
		assert.Contains(t, out, "deprecated asset category")
	})

	t.Run("supported names do not warn", func(t *testing.T) {
		for name, want := range map[string]AssetCategory{
			"inventory": AssetCategory_CATEGORY_INVENTORY,
			"cicd":      AssetCategory_CATEGORY_CICD,
		} {
			var c AssetCategory
			out := withCapturedLog(t, func() {
				require.NoError(t, c.UnmarshalJSON([]byte(`"`+name+`"`)))
			})
			assert.Equal(t, want, c, name)
			assert.Empty(t, out, name)
		}
	})

	t.Run("numeric form does not warn", func(t *testing.T) {
		var c AssetCategory
		out := withCapturedLog(t, func() {
			require.NoError(t, c.UnmarshalJSON([]byte(`1`)))
		})
		assert.Equal(t, AssetCategory(1), c)
		assert.Empty(t, out)
	})

	t.Run("unknown name errors", func(t *testing.T) {
		var c AssetCategory
		err := c.UnmarshalJSON([]byte(`"nope"`))
		require.Error(t, err)
		assert.Contains(t, err.Error(), "unknown asset category value")
	})
}

// The option names are those that providers declare in their connection packages.
func TestCloneWithoutCredentials_Options(t *testing.T) {
	secret := []string{
		"token", "user-token", "admin-token", "scim-token", "admin-auth-token", "refresh-token", "oidc-token",
		"api-key", "app-key", "application-key", "integration-key", "secret-key", "access-key", "service-account-key",
		"password", "ycql-password", "api-secret", "client-secret", "shared-secret", "access-key-secret",
		"application-credential-secret", "secret-id", "private-key", "app-private-key-content", "API_TOKEN",
	}
	kept := map[string]string{
		"identity-token-file": "/run/token", "api-key-file": "/run/key", "private-key-path": "/run/key",
		"private-key-id": "id", "access-key-id": "id", "public-key": "public", "tls-key": "/run/tls.key", "sslkey": "/run/ssl.key",
		"auth-method": "certificate", "base-url": "https://api.example.com/v1?a=b", "contact": "ops@example.com",
	}
	options := map[string]string{"http-url": "https://user:the-value@git.example.com/repo.git", "url": "https://user:the-value@bad host/"}
	for _, name := range secret {
		options[name] = "the-value"
	}
	for name, value := range kept {
		options[name] = value
	}
	asset := &Asset{RelatedAssets: []*Asset{{Connections: []*Config{{Options: options}}}}}

	got := asset.CloneWithoutCredentials().RelatedAssets[0].Connections[0].Options
	kept["http-url"] = "https://git.example.com/repo.git"
	assert.Equal(t, kept, got)
	assert.Equal(t, "the-value", options["token"], "the asset is not changed")
}
