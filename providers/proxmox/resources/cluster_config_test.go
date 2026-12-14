// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func newCorosync(t *testing.T, routes map[string]string) *mqlProxmoxCorosync {
	t.Helper()
	res, err := CreateResource(pveRuntime(t, routes), "proxmox.corosync", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlProxmoxCorosync)
}

func TestCorosyncCryptoFields(t *testing.T) {
	// Synthetic: a cluster with explicit knet crypto options in its totem
	// section; no live cluster showed this.
	c := newCorosync(t, map[string]string{
		"/api2/json/cluster/config/join": `{
			"config_digest": "abc",
			"totem": {
				"cluster_name": "prod",
				"secauth": "on",
				"transport": "knet",
				"crypto_cipher": "aes128",
				"crypto_hash": "sha1",
				"crypto_model": "openssl"
			},
			"nodelist": []
		}`,
	})

	want := map[string]*plugin.TValue[string]{
		"knet":    c.GetTransport(),
		"aes128":  c.GetCryptoCipher(),
		"sha1":    c.GetCryptoHash(),
		"openssl": c.GetCryptoModel(),
	}
	for expected, got := range want {
		require.NoError(t, got.Error)
		require.False(t, got.IsNull(), expected)
		require.Equal(t, expected, got.Data)
	}
	sa := c.GetSecureAuthentication()
	require.NoError(t, sa.Error)
	require.False(t, sa.IsNull())
	require.True(t, sa.Data)
}

func TestCorosyncCryptoFields_Unset(t *testing.T) {
	// Synthetic: a totem section with no crypto_* or transport options, the
	// shape Proxmox VE writes when it creates a cluster, here with secauth
	// turned off.
	c := newCorosync(t, map[string]string{
		"/api2/json/cluster/config/join": `{
			"totem": {"cluster_name": "prod", "config_version": "2", "secauth": "off", "version": "2"},
			"nodelist": []
		}`,
	})

	for name, got := range map[string]*plugin.TValue[string]{
		"transport":    c.GetTransport(),
		"cryptoCipher": c.GetCryptoCipher(),
		"cryptoHash":   c.GetCryptoHash(),
		"cryptoModel":  c.GetCryptoModel(),
	} {
		require.NoError(t, got.Error, name)
		require.True(t, got.IsNull(), "%s must be null when unset, not empty", name)
	}
	sa := c.GetSecureAuthentication()
	require.NoError(t, sa.Error)
	require.False(t, sa.IsNull())
	require.False(t, sa.Data)
}

func TestCorosyncCryptoFields_StandaloneNode(t *testing.T) {
	// Synthetic: a standalone node has no corosync configuration, which
	// PVE reports as an error on the join route.
	c := newCorosync(t, map[string]string{})

	require.True(t, c.GetCryptoCipher().IsNull())
	require.True(t, c.GetCryptoHash().IsNull())
	require.True(t, c.GetTransport().IsNull())
	sa := c.GetSecureAuthentication()
	require.NoError(t, sa.Error)
	require.True(t, sa.IsNull())
}
