// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	web "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/appservice/armappservice/v6"
	"github.com/stretchr/testify/assert"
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
