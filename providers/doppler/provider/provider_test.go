// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	"go.mondoo.com/mql/providers/doppler/connection"
)

func testConnection(t *testing.T, body string) *connection.DopplerConnection {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v3/me", r.URL.Path)
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	conf := &inventory.Config{
		Options:     map[string]string{connection.OptionAPIURL: srv.URL},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "test-token")},
	}
	conn, err := connection.NewDopplerConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	return conn
}

func TestDetect(t *testing.T) {
	// Synthetic: from https://docs.doppler.com/reference/auth-me
	conn := testConnection(t, `{"slug":"5ba6e0fd","name":"Doppler-Test","type":"cli","workplace":{"slug":"2faa85f6610102d983522","name":"Doppler University"}}`)
	asset := &inventory.Asset{}
	require.NoError(t, (&Service{}).detect(asset, conn))
	assert.Equal(t, "Doppler Workplace Doppler University", asset.Name)
	assert.Equal(t, "doppler-workplace", asset.Platform.Name)
	assert.Equal(t, []string{"doppler"}, asset.Platform.Family)
	assert.Equal(t, "api", asset.Platform.Kind)
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/doppler/workplace/2faa85f6610102d983522"}, asset.PlatformIds)
}

func TestDetectWithoutWorkplaceFails(t *testing.T) {
	// Synthetic: a token answer without a workplace; no target showed this.
	conn := testConnection(t, `{"slug":"5ba6e0fd","type":"cli"}`)
	assert.Error(t, (&Service{}).detect(&inventory.Asset{}, conn))
}

func TestParseCLIReadsTokenFromEnvironment(t *testing.T) {
	t.Setenv(connection.TokenEnvVar, "env-token")
	res, err := (&Service{}).ParseCLI(&plugin.ParseCLIReq{Connector: "doppler"})
	require.NoError(t, err)
	creds := res.Asset.Connections[0].Credentials
	require.Len(t, creds, 1)
	assert.Equal(t, "env-token", string(creds[0].Secret))
}
