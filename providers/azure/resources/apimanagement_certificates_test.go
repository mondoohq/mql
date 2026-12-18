// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	apim "github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/apimanagement/armapimanagement/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testApimServiceID = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg1/providers/Microsoft.ApiManagement/service/apimService1"

func TestApimHostnameConfigurationArgs(t *testing.T) {
	expiry := time.Date(2036, 1, 1, 7, 0, 0, 0, time.UTC)

	t.Run("key vault certificate", func(t *testing.T) {
		// Synthetic: shape of the hostnameConfigurations entry in the
		// armapimanagement v3 service Get example; no live service was available.
		args, kv := apimHostnameConfigurationArgs(testApimServiceID, 0, &apim.HostnameConfiguration{
			Type:              new(apim.HostnameTypeProxy),
			HostName:          new("gateway1.msitesting.net"),
			CertificateSource: new(apim.CertificateSourceKeyVault),
			CertificateStatus: new(apim.CertificateStatusCompleted),
			Certificate: &apim.CertificateInformation{
				Subject:    new("CN=*.msitesting.net"),
				Thumbprint: new("9833D531D7A45C565766F2A85908BD794E8E8D9F"),
				Expiry:     &expiry,
			},
			DefaultSSLBinding:          new(true),
			NegotiateClientCertificate: new(false),
			KeyVaultID:                 new("https://rpbvtkeyvaultintegration.vault.azure.net/secrets/msitestingCert"),
			CertificatePassword:        new("PASSWORDLEAK"),
			EncodedCertificate:         new("CERTLEAK"),
		})
		assert.Equal(t, testApimServiceID+"/hostnameConfigurations/Proxy/gateway1.msitesting.net", args["__id"].Value)
		assert.Equal(t, "Proxy", args["type"].Value)
		assert.Equal(t, "gateway1.msitesting.net", args["hostName"].Value)
		assert.Equal(t, "KeyVault", args["certificateSource"].Value)
		assert.Equal(t, "Completed", args["certificateStatus"].Value)
		assert.Equal(t, "CN=*.msitesting.net", args["certificateSubject"].Value)
		assert.Equal(t, "9833D531D7A45C565766F2A85908BD794E8E8D9F", args["certificateThumbprint"].Value)
		assert.Equal(t, &expiry, args["certificateExpiry"].Value)
		assert.Equal(t, true, args["defaultSslBinding"].Value)
		assert.Equal(t, false, args["negotiateClientCertificate"].Value)
		assert.Equal(t, "https://rpbvtkeyvaultintegration.vault.azure.net/secrets/msitestingCert", kv)
		for k, v := range args {
			assert.NotEqual(t, "PASSWORDLEAK", v.Value, k)
			assert.NotEqual(t, "CERTLEAK", v.Value, k)
		}
	})

	t.Run("built-in default hostname without certificate details", func(t *testing.T) {
		// Synthetic: the default azure-api.net hostname reports no certificate
		// information, so the certificate fields are null, not empty.
		args, kv := apimHostnameConfigurationArgs(testApimServiceID, 1, &apim.HostnameConfiguration{
			Type:              new(apim.HostnameTypeProxy),
			HostName:          new("apimService1.azure-api.net"),
			CertificateSource: new(apim.CertificateSourceBuiltIn),
		})
		assert.Equal(t, "BuiltIn", args["certificateSource"].Value)
		assert.Nil(t, args["certificateStatus"].Value)
		assert.Nil(t, args["certificateSubject"].Value)
		assert.Nil(t, args["certificateThumbprint"].Value)
		assert.Nil(t, args["certificateExpiry"].Value)
		assert.Nil(t, args["defaultSslBinding"].Value)
		assert.Nil(t, args["negotiateClientCertificate"].Value)
		assert.Empty(t, kv)
	})

	t.Run("id falls back to position without type and hostname", func(t *testing.T) {
		// Synthetic: two entries without type and hostname must not share an id.
		a, _ := apimHostnameConfigurationArgs(testApimServiceID, 2, &apim.HostnameConfiguration{})
		b, _ := apimHostnameConfigurationArgs(testApimServiceID, 3, &apim.HostnameConfiguration{})
		assert.NotEqual(t, a["__id"].Value, b["__id"].Value)
	})
}

func TestApimCACertificateArgs(t *testing.T) {
	expiry := time.Date(2030, 3, 4, 0, 0, 0, 0, time.UTC)

	// Synthetic: shape of ServiceProperties.Certificates in the armapimanagement v3 models.
	args := apimCACertificateArgs(testApimServiceID, 0, &apim.CertificateConfiguration{
		StoreName: new(apim.CertificateConfigurationStoreNameRoot),
		Certificate: &apim.CertificateInformation{
			Subject:    new("CN=Contoso Root CA"),
			Thumbprint: new("A1B2C3"),
			Expiry:     &expiry,
		},
		EncodedCertificate: new("CERTLEAK"),
	})
	assert.Equal(t, testApimServiceID+"/caCertificates/Root/A1B2C3", args["__id"].Value)
	assert.Equal(t, "Root", args["storeName"].Value)
	assert.Equal(t, "CN=Contoso Root CA", args["subject"].Value)
	assert.Equal(t, "A1B2C3", args["thumbprint"].Value)
	assert.Equal(t, &expiry, args["expiry"].Value)

	// Synthetic: no certificate information; fields are null and the id is positional.
	bare := apimCACertificateArgs(testApimServiceID, 4, &apim.CertificateConfiguration{
		StoreName: new(apim.CertificateConfigurationStoreNameCertificateAuthority),
	})
	assert.Equal(t, testApimServiceID+"/caCertificates/4", bare["__id"].Value)
	assert.Equal(t, "CertificateAuthority", bare["storeName"].Value)
	assert.Nil(t, bare["subject"].Value)
	assert.Nil(t, bare["thumbprint"].Value)
	assert.Nil(t, bare["expiry"].Value)
}

func TestApimCertificateArgs(t *testing.T) {
	expiry := time.Date(2037, 1, 1, 7, 0, 0, 0, time.UTC)

	// Synthetic: values from the armapimanagement v3 CertificateClient.ListByService example.
	args, kv := apimCertificateArgs(&apim.CertificateContract{
		ID:   new(testApimServiceID + "/certificates/templateCertkv"),
		Name: new("templateCertkv"),
		Properties: &apim.CertificateContractProperties{
			ExpirationDate: &expiry,
			Subject:        new("CN=*.msitesting.net"),
			Thumbprint:     new("EA9AD690"),
			KeyVault: &apim.KeyVaultContractProperties{
				SecretIdentifier: new("https://rpbvtkeyvaultintegration.vault.azure.net/secrets/msitestingCert"),
			},
		},
	})
	assert.Equal(t, testApimServiceID+"/certificates/templateCertkv", args["id"].Value)
	assert.Equal(t, "templateCertkv", args["name"].Value)
	assert.Equal(t, "CN=*.msitesting.net", args["subject"].Value)
	assert.Equal(t, "EA9AD690", args["thumbprint"].Value)
	assert.Equal(t, &expiry, args["expirationDate"].Value)
	assert.Equal(t, "https://rpbvtkeyvaultintegration.vault.azure.net/secrets/msitestingCert", kv)

	// Synthetic: a certificate stored in the service has no Key Vault reference.
	_, kv = apimCertificateArgs(&apim.CertificateContract{
		ID:         new(testApimServiceID + "/certificates/uploaded"),
		Properties: &apim.CertificateContractProperties{Subject: new("CN=uploaded")},
	})
	assert.Empty(t, kv)

	// Synthetic: no properties; every value field is null.
	bare, kv := apimCertificateArgs(&apim.CertificateContract{ID: new(testApimServiceID + "/certificates/bare")})
	require.Contains(t, bare, "subject")
	assert.Nil(t, bare["subject"].Value)
	assert.Nil(t, bare["thumbprint"].Value)
	assert.Nil(t, bare["expirationDate"].Value)
	assert.Empty(t, kv)
}
