// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	azTenantA   = "22222222-2222-2222-2222-222222222222"
	azTenantB   = "44444444-4444-4444-4444-444444444444"
	azSPWithSub = "cccccccc-0000-0000-0000-00000000000c"
	azSPNoSub   = "dddddddd-0000-0000-0000-00000000000d"
)

func azureFixtures(t *testing.T) AzureFiles {
	t.Helper()
	f := AzureFiles{ProfilePath: "/p", CachePath: "/c", ServicePrincipalsPath: "/s"}
	var err error
	f.Profile, err = ParseAzureProfile(readFixture(t, "azure/azureProfile.json"))
	require.NoError(t, err)
	f.Cache, err = ParseAzureTokenCache(readFixture(t, "azure/msal_token_cache.json"))
	require.NoError(t, err)
	f.ServicePrincipals, err = ParseAzureServicePrincipals(readFixture(t, "azure/service_principal_entries.json"))
	require.NoError(t, err)
	return f
}

// Synthetic: testdata/azure, hand-written in the layouts the Azure CLI 2.x
// writes: the profile with its byte order mark, the MSAL token cache, and
// the service principal store. Every entry has the same shape: principal,
// subscription as account, tenant, and whether its secret is stored.
func TestAzureEntries(t *testing.T) {
	entries := AzureEntries(azureFixtures(t))
	requireNoSecret(t, entries...)
	assert.Equal(t, []Entry{
		// subscriptions of a user with a cached refresh token
		{Kind: KindAzureCLI, File: "/p", Key: "subscription/11111111-1111-1111-1111-111111111111/" + azTenantA, Principal: "alice@example.com", Account: "11111111-1111-1111-1111-111111111111", Tenant: azTenantA, HasSecret: true},
		{Kind: KindAzureCLI, File: "/p", Key: "subscription/33333333-3333-3333-3333-333333333333/" + azTenantA, Principal: "alice@example.com", Account: "33333333-3333-3333-3333-333333333333", Tenant: azTenantA, HasSecret: true},
		// subscription of a service principal with a stored secret
		{Kind: KindAzureCLI, File: "/p", Key: "subscription/55555555-5555-5555-5555-555555555555/" + azTenantA, Principal: azSPWithSub, Account: "55555555-5555-5555-5555-555555555555", Tenant: azTenantA, HasSecret: true},
		// a cached account with no subscription and no refresh token
		{Kind: KindAzureCLI, File: "/c", Key: "account/bob@example.org/" + azTenantB, Principal: "bob@example.org", Tenant: azTenantB},
		// a stored service principal with a certificate and no subscription
		{Kind: KindAzureCLI, File: "/s", Key: "service-principal/" + azSPNoSub + "/" + azTenantB, Principal: azSPNoSub, Tenant: azTenantB, HasSecret: true},
	}, entries)
}

// Synthetic: a subscription whose credential is not stored holds no
// secret: no token cache, no refresh token for the user, no entry for the
// service principal.
func TestAzureEntriesWithoutStoredSecret(t *testing.T) {
	f := azureFixtures(t)
	f.Cache, f.ServicePrincipals = nil, nil
	entries := AzureEntries(f)
	require.Len(t, entries, 3)
	for _, e := range entries {
		assert.False(t, e.HasSecret, e.Key)
		assert.NoError(t, e.HasSecretErr, e.Key)
	}

	f = azureFixtures(t)
	f.Cache.RefreshToken = nil
	f.ServicePrincipals.entries = f.ServicePrincipals.entries[1:]
	for _, e := range AzureEntries(f)[:3] {
		assert.False(t, e.HasSecret, e.Key)
	}
}

// Synthetic: when the file that decides hasSecret could not be evaluated,
// the entries it decides carry the error and the others are unaffected.
func TestAzureEntriesUnknown(t *testing.T) {
	cacheErr, spErr := errors.New("cache"), errors.New("sp")

	f := azureFixtures(t)
	f.Cache, f.CacheErr = nil, cacheErr
	entries := AzureEntries(f)
	require.Len(t, entries, 4)
	assert.Equal(t, cacheErr, entries[0].HasSecretErr)
	assert.Equal(t, cacheErr, entries[1].HasSecretErr)
	assert.NoError(t, entries[2].HasSecretErr)
	assert.True(t, entries[2].HasSecret)

	f = azureFixtures(t)
	f.ServicePrincipals, f.ServicePrincipalsErr = nil, spErr
	entries = AzureEntries(f)
	require.Len(t, entries, 4)
	assert.NoError(t, entries[0].HasSecretErr)
	assert.True(t, entries[0].HasSecret)
	assert.Equal(t, spErr, entries[2].HasSecretErr)
}

// Synthetic: an ID that is no GUID is not kept, and the entry keeps its
// place in the file.
func TestAzureEntriesNoSecretInIdentifiers(t *testing.T) {
	p, err := ParseAzureProfile(fx(`{"subscriptions": [{"id": "@secret@", "tenantId": "@secret@", "user": {"name": "alice@example.com", "type": "user"}}]}`))
	require.NoError(t, err)
	entries := AzureEntries(AzureFiles{ProfilePath: "/p", Profile: p})
	requireNoSecret(t, entries...)
	assert.Equal(t, []Entry{{Kind: KindAzureCLI, File: "/p", Key: "subscription/#0/", Principal: "alice@example.com"}}, entries)
}

// Synthetic: files that do not parse.
func TestParseAzureMalformed(t *testing.T) {
	_, err := ParseAzureProfile([]byte(`{"subscriptions": 1}`))
	assert.Error(t, err)
	_, err = ParseAzureTokenCache([]byte(`[`))
	assert.Error(t, err)
	_, err = ParseAzureServicePrincipals([]byte(`{"client_id": "x"}`))
	assert.Error(t, err)
}
