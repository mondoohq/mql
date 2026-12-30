// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
)

func TestResolveCredential(t *testing.T) {
	// Synthetic: static key pairs, a temporary credential and half a key pair; no target showed this.
	cred, err := resolveCredential("AKIDexample", "key", "")
	require.NoError(t, err)
	assert.Equal(t, "AKIDexample", cred.GetSecretId())
	assert.Equal(t, "", cred.GetToken())

	cred, err = resolveCredential("AKIDexample", "key", "token")
	require.NoError(t, err)
	assert.Equal(t, "token", cred.GetToken(), "a security token makes a temporary credential")

	_, err = resolveCredential("AKIDexample", "", "")
	assert.Error(t, err, "half a key pair is an error, not a silent fallback to another identity")
	_, err = resolveCredential("", "key", "")
	assert.Error(t, err)
}

func TestResolveCredentialFallsBackToProfileFile(t *testing.T) {
	// Synthetic: no flags, no environment and no credentials file; no target showed this.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("TENCENTCLOUD_CREDENTIALS_FILE", "")
	_, err := resolveCredential("", "", "")
	require.Error(t, err, "no flags, no environment and no credentials file")
	assert.Contains(t, err.Error(), EnvSecretID)
}

func TestVaultSecrets(t *testing.T) {
	// Synthetic: secrets from the vault and from the environment; no target showed this.
	creds := []*vault.Credential{
		nil,
		vault.NewPasswordCredential("", "vault-key"),
		{Type: vault.CredentialType_bearer, Secret: []byte("vault-token")},
	}
	key, token := vaultSecrets(creds, "env-key", "env-token")
	assert.Equal(t, "vault-key", key, "the vault wins over the environment")
	assert.Equal(t, "vault-token", token)

	key, token = vaultSecrets(nil, "env-key", "")
	assert.Equal(t, "env-key", key)
	assert.Equal(t, "", token)
}

func TestNewConnectionOptions(t *testing.T) {
	// Synthetic: connection options with and without a region filter; no target showed this.
	t.Setenv(EnvSecretID, "")
	t.Setenv(EnvSecretKey, "")
	t.Setenv(EnvSecurityToken, "")
	t.Setenv(EnvRegion, "")
	conf := &inventory.Config{
		Options: map[string]string{
			OptionSecretID: "AKIDexample",
			OptionRegion:   "ap-singapore",
			OptionRegions:  " ap-singapore, ap-tokyo ,,",
		},
		Credentials: []*vault.Credential{vault.NewPasswordCredential("", "key")},
	}
	conn, err := NewTencentcloudConnection(1, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, "ap-singapore", conn.Region())
	assert.Equal(t, []string{"ap-singapore", "ap-tokyo"}, conn.RegionFilter())
	assert.Equal(t, "AKIDexample", conn.Credential().GetSecretId())

	conf.Options = map[string]string{OptionSecretID: "AKIDexample"}
	conn, err = NewTencentcloudConnection(2, &inventory.Asset{}, conf)
	require.NoError(t, err)
	assert.Equal(t, DefaultRegion, conn.Region())
	assert.Empty(t, conn.RegionFilter(), "no filter means every available region")
}

func TestFilterRegions(t *testing.T) {
	// Synthetic: region filters against an invented list of available regions; no target showed this.
	available := []string{"ap-guangzhou", "ap-shanghai", "ap-singapore"}
	assert.Equal(t, available, FilterRegions(available, nil))
	assert.Equal(t, []string{"ap-guangzhou", "ap-singapore"}, FilterRegions(available, []string{"ap-singapore", "ap-guangzhou"}),
		"the order of the available list is kept")
	assert.Equal(t, []string{}, FilterRegions(available, []string{"eu-nowhere-1"}),
		"a filter naming no available region queries nothing")
}

func TestRegionsInScope(t *testing.T) {
	// Synthetic: filters against an invented list of available regions; no target showed this.
	available := []string{"ap-guangzhou", "ap-singapore"}
	got, err := regionsInScope(available, []string{"ap-singapore", "eu-nowhere-1"})
	require.NoError(t, err)
	assert.Equal(t, []string{"ap-singapore"}, got)

	_, err = regionsInScope(available, []string{"eu-nowhere-1"})
	require.ErrorContains(t, err, "eu-nowhere-1", "a mistyped region is not an account without resources")

	_, err = regionsInScope(nil, nil)
	assert.Error(t, err)
}

func TestClientProfile(t *testing.T) {
	// Synthetic: the SDK client profile with and without an endpoint override; no target showed this.
	prof := newClientProfile("", false)
	assert.True(t, prof.DisableRegionBreaker, "a failing region must not be rerouted to another one")
	assert.Equal(t, "en-US", prof.Language)
	assert.Equal(t, "", prof.HttpProfile.Endpoint)

	prof = newClientProfile("127.0.0.1:1234", true)
	assert.Equal(t, "127.0.0.1:1234", prof.HttpProfile.Endpoint)
	assert.Equal(t, "HTTP", prof.HttpProfile.Scheme)
}

var _ common.CredentialIface = (*common.Credential)(nil)
