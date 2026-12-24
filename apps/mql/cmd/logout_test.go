// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/cli/config"
	"sigs.k8s.io/yaml"
)

func TestLogoutSession_KeepsOtherSettings(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)

	viper.Reset()
	t.Cleanup(viper.Reset)
	path := filepath.Join(t.TempDir(), "mondoo.yml")
	require.NoError(t, os.WriteFile(path, []byte(`mrn: //captain.api.mondoo.app/users/x
token: dummy
auth:
  method: oauth
  issuer: `+srv.URL+`
api_endpoint: https://us.api.mondoo.com
auto_update: false
providers_url: https://mirror.example.com/providers
`), 0o600))
	viper.SetConfigFile(path)
	require.NoError(t, viper.ReadInConfig())

	opts, err := config.Read()
	require.NoError(t, err)
	require.True(t, opts.IsOAuthSession())
	require.NoError(t, logoutSession(opts, false))

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	got := map[string]any{}
	require.NoError(t, yaml.Unmarshal(data, &got))
	assert.Equal(t, map[string]any{
		"api_endpoint":  "https://us.api.mondoo.com",
		"auto_update":   false,
		"providers_url": "https://mirror.example.com/providers",
	}, got)
}
