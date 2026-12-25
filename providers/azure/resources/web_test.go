// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	web "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/appservice/armappservice/v6"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSiteConfigCorsAllowedOrigins(t *testing.T) {
	t.Run("nil props returns empty slice", func(t *testing.T) {
		assert.Equal(t, []any{}, siteConfigCorsAllowedOrigins(nil))
	})
	t.Run("nil cors returns empty slice", func(t *testing.T) {
		assert.Equal(t, []any{}, siteConfigCorsAllowedOrigins(&web.SiteConfig{}))
	})
	t.Run("allowed origins are returned", func(t *testing.T) {
		a, b := "https://example.com", "*"
		props := &web.SiteConfig{Cors: &web.CorsSettings{AllowedOrigins: []*string{&a, &b}}}
		assert.Equal(t, []any{"https://example.com", "*"}, siteConfigCorsAllowedOrigins(props))
	})
}

func TestParseVersion(t *testing.T) {
	assert.False(t, isPlatformEol("python", ""))
	assert.False(t, isPlatformEol("python", "3.7"))
	assert.False(t, isPlatformEol("node", "12-lts"))
	assert.False(t, isPlatformEol("node", "10-lts"))
	assert.True(t, isPlatformEol("node", "11.1"))
	assert.True(t, isPlatformEol("node", "6.1"))
}

func TestKeyVaultSecretURI(t *testing.T) {
	// Synthetic: ARM returns the vault URI with a trailing slash.
	assert.Equal(t, "https://v.vault.azure.net/secrets/site-cert", keyVaultSecretURI("https://v.vault.azure.net/", "site-cert"))
	assert.Equal(t, "https://v.vault.azure.net/secrets/site-cert", keyVaultSecretURI("https://v.vault.azure.net", " site-cert "))
	assert.Empty(t, keyVaultSecretURI("", "site-cert"))
	assert.Empty(t, keyVaultSecretURI("https://v.vault.azure.net/", ""))
}

func TestCertificateByThumbprint(t *testing.T) {
	// Synthetic: hostname bindings and certificates report thumbprints in
	// upper case, but nothing guarantees it.
	cert := func(thumbprint string) *mqlAzureSubscriptionWebServiceCertificate {
		c := &mqlAzureSubscriptionWebServiceCertificate{}
		c.Thumbprint.Data = thumbprint
		return c
	}
	a, b := cert("AAAA1111"), cert("BBBB2222")
	certs := []any{a, b}
	assert.Same(t, b, certificateByThumbprint(certs, "bbbb2222"))
	assert.Same(t, a, certificateByThumbprint(certs, "AAAA1111"))
	assert.Nil(t, certificateByThumbprint(certs, "CCCC3333"))
	assert.Nil(t, certificateByThumbprint(nil, "AAAA1111"))
}

func TestAiIntegrationArgs(t *testing.T) {
	t.Run("no AI integration reads null", func(t *testing.T) {
		// Synthetic: an app with no aiIntegration block; no target showed this.
		args := aiIntegrationArgs(nil)
		assert.Nil(t, args["aiIntegrationApiSpecPath"].Value)
		assert.Nil(t, args["mcpAuthIssuer"].Value)
		assert.Nil(t, args["mcpAuthWellKnownOpenIdConfiguration"].Value)
		assert.Equal(t, []any{}, args["mcpAuthScopes"].Value)
	})
	t.Run("MCP without site auth keeps auth null", func(t *testing.T) {
		// Synthetic: MCP configured, no external JWT validation; no target showed this.
		args := aiIntegrationArgs(&web.AiIntegration{APISpecPath: to.Ptr("site/wwwroot/openapi.json")})
		assert.Equal(t, "site/wwwroot/openapi.json", args["aiIntegrationApiSpecPath"].Value)
		assert.Nil(t, args["mcpAuthAudience"].Value)
		assert.Nil(t, args["mcpAuthJwksUri"].Value)
	})
	t.Run("site auth is flattened", func(t *testing.T) {
		// Synthetic: every SiteAuthInfo member set; no target showed this.
		args := aiIntegrationArgs(&web.AiIntegration{SiteAuth: &web.SiteAuthInfo{
			Audience:                     to.Ptr("api://mcp"),
			Issuer:                       to.Ptr("https://login.example.com/tenant/v2.0"),
			JwksURI:                      to.Ptr("https://login.example.com/tenant/discovery/keys"),
			Scopes:                       []*string{to.Ptr("mcp.read"), nil, to.Ptr("mcp.write")},
			WellKnownOpenIDConfiguration: to.Ptr("https://login.example.com/tenant/.well-known/openid-configuration"),
		}})
		assert.Equal(t, "api://mcp", args["mcpAuthAudience"].Value)
		assert.Equal(t, "https://login.example.com/tenant/v2.0", args["mcpAuthIssuer"].Value)
		assert.Equal(t, "https://login.example.com/tenant/discovery/keys", args["mcpAuthJwksUri"].Value)
		assert.Equal(t, []any{"mcp.read", "mcp.write"}, args["mcpAuthScopes"].Value)
		assert.Equal(t, "https://login.example.com/tenant/.well-known/openid-configuration", args["mcpAuthWellKnownOpenIdConfiguration"].Value)
	})
}

func TestMcpServersToMql(t *testing.T) {
	// Synthetic: two apps exposing a server of the same name, plus a nil and
	// a nameless entry; no target showed this.
	runtime := cacheIDTestRuntime()
	const siteA = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites/a"
	const siteB = "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Web/sites/b"
	a, err := mcpServersToMql(runtime, siteA, []*web.McpServerConfig{
		nil,
		{Endpoint: to.Ptr("/nameless")},
		{Name: to.Ptr("orders"), Enabled: to.Ptr(true), Endpoint: to.Ptr("/mcp"), ToolList: []*string{to.Ptr("listOrders")}},
	})
	require.NoError(t, err)
	b, err := mcpServersToMql(runtime, siteB, []*web.McpServerConfig{
		{Name: to.Ptr("orders"), Enabled: to.Ptr(false)},
	})
	require.NoError(t, err)
	require.Len(t, a, 1)
	require.Len(t, b, 1)

	srvA := a[0].(*mqlAzureSubscriptionWebServiceAppsiteMcpServer)
	srvB := b[0].(*mqlAzureSubscriptionWebServiceAppsiteMcpServer)
	assert.True(t, srvA.Enabled.Data)
	assert.Equal(t, "/mcp", srvA.Endpoint.Data)
	assert.Equal(t, []any{"listOrders"}, srvA.Tools.Data)
	// Same server name on another app must not alias the first one.
	assert.False(t, srvB.Enabled.Data)
	assert.NotEqual(t, srvA.MqlID(), srvB.MqlID())
}

// Both policies come from one list, so once it was read each one is answered
// from the resource cache. The connection of the test runtime reaches no Azure.
//
// Measured: ids and names of an app's publishing credentials policies,
// 2026-12-25, with the subscription, group and app replaced. The app allowed
// both; that scm is refused is synthetic, to tell the two apart.
func TestSitePublishingPolicyIsReadFromTheCache(t *testing.T) {
	const siteID = "/subscriptions/sub-1/resourceGroups/rg/providers/Microsoft.Web/sites/app"
	runtime := runtimeForAsset(t, nil)
	for name, allow := range map[string]bool{"ftp": true, "scm": false} {
		_, err := publishingPolicyToMql(runtime, &web.CsmPublishingCredentialsPoliciesEntity{
			ID:         to.Ptr(siteID + "/basicPublishingCredentialsPolicies/" + name),
			Name:       to.Ptr(name),
			Properties: &web.CsmPublishingCredentialsPoliciesEntityProperties{Allow: to.Ptr(allow)},
		})
		require.NoError(t, err)
	}

	ftp, err := sitePublishingPolicy(runtime, siteID, "ftp")
	require.NoError(t, err)
	assert.True(t, ftp.Allow.Data)

	scm, err := sitePublishingPolicy(runtime, siteID, "scm")
	require.NoError(t, err)
	assert.False(t, scm.Allow.Data)
}
