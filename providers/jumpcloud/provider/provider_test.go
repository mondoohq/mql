// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func parseCLI(t *testing.T, flags map[string]string) (map[string]string, error) {
	t.Helper()
	t.Setenv("JUMPCLOUD_API_KEY", "")
	t.Setenv("JUMPCLOUD_ORG_ID", "")
	t.Setenv("JUMPCLOUD_REGION", "")
	t.Setenv("JUMPCLOUD_API_URL", "")
	f := map[string]*llx.Primitive{"api-key": llx.StringPrimitive("key")}
	for k, v := range flags {
		f[k] = llx.StringPrimitive(v)
	}
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: DefaultConnectionType, Flags: f})
	if err != nil {
		return nil, err
	}
	return res.Asset.Connections[0].Options, nil
}

func TestParseCLIRegion(t *testing.T) {
	opts, err := parseCLI(t, nil)
	require.NoError(t, err)
	assert.NotContains(t, opts, "region")
	assert.NotContains(t, opts, "url")

	opts, err = parseCLI(t, map[string]string{"region": "EU"})
	require.NoError(t, err)
	assert.Equal(t, "eu", opts["region"])

	_, err = parseCLI(t, map[string]string{"region": "apac"})
	assert.Error(t, err)
}

func TestParseCLIAPIURL(t *testing.T) {
	opts, err := parseCLI(t, map[string]string{"api-url": "https://console.eu.jumpcloud.com/api/", "region": "us"})
	require.NoError(t, err)
	assert.Equal(t, "https://console.eu.jumpcloud.com/api", opts["url"])
	assert.NotContains(t, opts, "region")

	_, err = parseCLI(t, map[string]string{"api-url": "console.eu.jumpcloud.com"})
	assert.Error(t, err)
}

func TestParseCLIRegionFromEnv(t *testing.T) {
	t.Setenv("JUMPCLOUD_API_KEY", "key")
	t.Setenv("JUMPCLOUD_REGION", "eu")
	res, err := Init().ParseCLI(&plugin.ParseCLIReq{Connector: DefaultConnectionType})
	require.NoError(t, err)
	assert.Equal(t, "eu", res.Asset.Connections[0].Options["region"])
}
