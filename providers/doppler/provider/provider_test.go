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
	"go.mondoo.com/mql/llx"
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

// Synthetic: --identity with --identity-token-file goes into the options and
// DOPPLER_TOKEN in the environment is not added as a credential.
func TestParseCLIIdentity(t *testing.T) {
	t.Setenv(connection.TokenEnvVar, "env-token")
	res, err := (&Service{}).ParseCLI(&plugin.ParseCLIReq{Connector: "doppler", Flags: map[string]*llx.Primitive{
		"identity":            llx.StringPrimitive("id"),
		"identity-token-file": llx.StringPrimitive("/path/token"),
	}})
	require.NoError(t, err)
	conf := res.Asset.Connections[0]
	assert.Empty(t, conf.Credentials)
	assert.Equal(t, "id", conf.Options[connection.OptionIdentity])
	assert.Equal(t, "/path/token", conf.Options[connection.OptionIdentityTokenFile])
}

// Synthetic: a token flag and an identity are mutually exclusive, and the two
// identity flags come together.
func TestParseCLIIdentityConflicts(t *testing.T) {
	t.Setenv(connection.TokenEnvVar, "")
	for name, flags := range map[string]map[string]*llx.Primitive{
		"token and identity": {
			"token":               llx.StringPrimitive("flag-token"),
			"identity":            llx.StringPrimitive("id"),
			"identity-token-file": llx.StringPrimitive("/path/token"),
		},
		"identity only":   {"identity": llx.StringPrimitive("id")},
		"token file only": {"identity-token-file": llx.StringPrimitive("/path/token")},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := (&Service{}).ParseCLI(&plugin.ParseCLIReq{Connector: "doppler", Flags: flags})
			assert.Error(t, err)
		})
	}
}
