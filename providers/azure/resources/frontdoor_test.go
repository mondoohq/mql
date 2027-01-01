// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/cdn/armcdn/v4"
	"github.com/stretchr/testify/assert"
)

func TestAfdCustomDomainTLSArgs(t *testing.T) {
	t.Run("custom groups with hybrid post-quantum key exchange", func(t *testing.T) {
		// Measured: Front Door Standard custom domain, api-version 2026-10-01, 2026-12-03.
		args := afdCustomDomainTLSArgs(&armcdn.AFDDomainHTTPSParameters{
			CertificateType:    to.Ptr(armcdn.AfdCertificateTypeManagedCertificate),
			MinimumTLSVersion:  to.Ptr(armcdn.AfdMinimumTLSVersionTLS12),
			CipherSuiteSetType: to.Ptr(armcdn.AfdCipherSuiteSetTypeCustomized),
			CustomizedCipherSuiteSet: &armcdn.AFDDomainHTTPSCustomizedCipherSuiteSet{
				CipherSuiteSetForTls12: []*armcdn.AfdCustomizedCipherSuiteForTls12{to.Ptr(armcdn.AfdCustomizedCipherSuiteForTls12("ECDHE_RSA_AES256_GCM_SHA384"))},
				CipherSuiteSetForTls13: []*armcdn.AfdCustomizedCipherSuiteForTls13{to.Ptr(armcdn.AfdCustomizedCipherSuiteForTls13("TLS_AES_256_GCM_SHA384"))},
			},
			ServerTLSGroupPolicy: to.Ptr(armcdn.AfdServerTLSGroupPolicyCustom),
			ServerTLSGroups: []*armcdn.AfdServerTLSGroup{
				to.Ptr(armcdn.AfdServerTLSGroupX25519MLKEM768),
				to.Ptr(armcdn.AfdServerTLSGroupSecP384R1MLKEM1024),
				to.Ptr(armcdn.AfdServerTLSGroupX25519),
			},
		})
		assert.Equal(t, "TLS12", args["tlsMinimumVersion"].Value)
		assert.Equal(t, "ManagedCertificate", args["tlsCertificateType"].Value)
		assert.Equal(t, "Customized", args["tlsCipherSuiteSetType"].Value)
		assert.Equal(t, []any{"ECDHE_RSA_AES256_GCM_SHA384"}, args["tlsCustomizedCipherSuitesTls12"].Value)
		assert.Equal(t, []any{"TLS_AES_256_GCM_SHA384"}, args["tlsCustomizedCipherSuitesTls13"].Value)
		assert.Equal(t, "Custom", args["tlsServerGroupPolicy"].Value)
		assert.Equal(t, []any{"X25519MLKEM768", "SecP384r1MLKEM1024", "X25519"}, args["tlsServerGroups"].Value)
	})

	t.Run("service defaults", func(t *testing.T) {
		// Measured: a custom domain created with only certificateType and
		// minimumTlsVersion; the service filled in TLS12_2022 and Standard, and
		// returned null for the customized suites and the group list.
		args := afdCustomDomainTLSArgs(&armcdn.AFDDomainHTTPSParameters{
			CertificateType:      to.Ptr(armcdn.AfdCertificateTypeManagedCertificate),
			MinimumTLSVersion:    to.Ptr(armcdn.AfdMinimumTLSVersionTLS12),
			CipherSuiteSetType:   to.Ptr(armcdn.AfdCipherSuiteSetTypeTLS122022),
			ServerTLSGroupPolicy: to.Ptr(armcdn.AfdServerTLSGroupPolicyStandard),
		})
		assert.Equal(t, "TLS12_2022", args["tlsCipherSuiteSetType"].Value)
		assert.Equal(t, "Standard", args["tlsServerGroupPolicy"].Value)
		assert.Empty(t, args["tlsServerGroups"].Value)
		assert.Empty(t, args["tlsCustomizedCipherSuitesTls12"].Value)
		assert.Empty(t, args["tlsCustomizedCipherSuitesTls13"].Value)
	})

	t.Run("no HTTPS settings", func(t *testing.T) {
		// Synthetic: a domain the API returns without tlsSettings; no target showed this.
		args := afdCustomDomainTLSArgs(nil)
		assert.Equal(t, "", args["tlsServerGroupPolicy"].Value)
		assert.Equal(t, []any{}, args["tlsServerGroups"].Value)
		assert.Equal(t, "", args["tlsCipherSuiteSetType"].Value)
	})

	t.Run("nil entries in group list", func(t *testing.T) {
		// Synthetic: the SDK models groups as []*T; a nil element must not panic or appear.
		args := afdCustomDomainTLSArgs(&armcdn.AFDDomainHTTPSParameters{
			ServerTLSGroups: []*armcdn.AfdServerTLSGroup{nil, to.Ptr(armcdn.AfdServerTLSGroupX25519MLKEM768)},
		})
		assert.Equal(t, []any{"X25519MLKEM768"}, args["tlsServerGroups"].Value)
	})
}

func TestAfdCustomDomainMTLSArgs(t *testing.T) {
	secret := "/subscriptions/s/resourceGroups/rg/providers/Microsoft.Cdn/profiles/p/secrets/ca"
	t.Run("client certificate required", func(t *testing.T) {
		// Synthetic: SDK types with one empty secret reference; no target showed this.
		args := afdCustomDomainMTLSArgs(&armcdn.ClientCertificateRequiredAndValidatedAdvancedSettings{
			Scenario:     to.Ptr(armcdn.MtlsScenarioTypeClientCertificateRequiredAndValidated),
			AllowedFqdns: []*string{to.Ptr("client.example.com")},
			Secrets:      []*armcdn.ResourceReference{{ID: &secret}, nil, {}},
		})
		assert.Equal(t, "ClientCertificateRequiredAndValidated", args["mtlsScenario"].Value)
		assert.Equal(t, []any{"client.example.com"}, args["mtlsAllowedFqdns"].Value)
		assert.Equal(t, []any{secret}, args["mtlsSecretIds"].Value)
		assert.Nil(t, args["mtlsCertificateRevocationCheck"].Value)
	})
	t.Run("not configured", func(t *testing.T) {
		// Synthetic: a domain without mutual TLS; no target showed this.
		args := afdCustomDomainMTLSArgs(nil)
		assert.Nil(t, args["mtlsScenario"].Value)
		assert.Equal(t, []any{}, args["mtlsSecretIds"].Value)
	})
}
