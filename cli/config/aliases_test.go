// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
)

func throwawayKey(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func loadTestConfig(t *testing.T, values map[string]any) (string, *Config) {
	data, err := json.Marshal(values)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "creds.json")
	require.NoError(t, os.WriteFile(path, data, 0o600))

	viper.Reset()
	oldPath, oldSource, oldLoaded, oldUser := Path, Source, LoadedConfig, UserProvidedPath
	t.Cleanup(func() {
		viper.Reset()
		Path, Source, LoadedConfig, UserProvidedPath = oldPath, oldSource, oldLoaded, oldUser
	})
	t.Setenv("MONDOO_CONFIG_BASE64", "")
	UserProvidedPath = path
	InitViperConfig()

	cfg, err := Read()
	require.NoError(t, err)
	return path, cfg
}

func camelCaseCredential(key string) map[string]any {
	return map[string]any{
		"mrn":         "//agents.api.mondoo.app/spaces/test/serviceaccounts/test",
		"certificate": "test-certificate",
		"privateKey":  key,
		"scopeMrn":    "//captain.api.mondoo.app/spaces/test",
		"apiEndpoint": "https://eu.api.mondoo.com",
	}
}

func TestCamelCaseServiceAccount(t *testing.T) {
	key := throwawayKey(t)

	t.Run("loads like the snake_case spelling", func(t *testing.T) {
		_, cfg := loadTestConfig(t, camelCaseCredential(key))
		cred := cfg.GetServiceCredential()
		require.NotNil(t, cred)
		assert.Equal(t, key, cred.PrivateKey)
		assert.Equal(t, "//captain.api.mondoo.app/spaces/test", cred.ScopeMrn)
		assert.Equal(t, "https://eu.api.mondoo.com", cred.ApiEndpoint)
		_, err := upstream.NewServiceAccountRangerPlugin(cred)
		assert.NoError(t, err)
	})

	t.Run("older scope spellings", func(t *testing.T) {
		for _, name := range []string{"parentMrn", "spaceMrn"} {
			_, cfg := loadTestConfig(t, map[string]any{name: "scope"})
			assert.Equal(t, "scope", cfg.GetScopeMrn(), name)
		}
	})

	t.Run("snake_case wins", func(t *testing.T) {
		values := camelCaseCredential("camel")
		values["private_key"] = "snake"
		_, cfg := loadTestConfig(t, values)
		assert.Equal(t, "snake", cfg.PrivateKey)
		assert.False(t, viper.IsSet("privatekey"))
	})

	t.Run("environment still overrides the file", func(t *testing.T) {
		t.Setenv("MONDOO_API_ENDPOINT", "https://env.example.com")
		_, cfg := loadTestConfig(t, camelCaseCredential(key))
		assert.Equal(t, "https://env.example.com", cfg.APIEndpoint)
	})

	t.Run("base64 config", func(t *testing.T) {
		loadTestConfig(t, nil)
		data, err := json.Marshal(camelCaseCredential(key))
		require.NoError(t, err)
		viper.Reset()
		t.Setenv("MONDOO_CONFIG_BASE64", base64.StdEncoding.EncodeToString(data))
		InitViperConfig()
		cfg, err := Read()
		require.NoError(t, err)
		assert.Equal(t, key, cfg.PrivateKey)
	})

	t.Run("stored as snake_case, readable by the owner only", func(t *testing.T) {
		path, _ := loadTestConfig(t, camelCaseCredential(key))
		require.NoError(t, StoreConfig())
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Contains(t, string(data), `"private_key"`)
		assert.NotContains(t, string(data), "privatekey")
		assert.NotContains(t, string(data), "privateKey")
		if os.PathSeparator == '/' {
			info, err := os.Stat(path)
			require.NoError(t, err)
			assert.Equal(t, PrivateFileMode, info.Mode().Perm())
		}
	})
}

func TestMissingPrivateKeyError(t *testing.T) {
	_, err := upstream.NewServiceAccountRangerPlugin(&upstream.ServiceAccountCredentials{Mrn: "test"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "private_key")
}
