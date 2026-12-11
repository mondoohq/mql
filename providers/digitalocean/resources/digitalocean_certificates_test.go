// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizePEM(t *testing.T) {
	// Synthetic: whitespace around a bundle and a missing final newline; no
	// target showed this.
	assert.Equal(t, "", normalizePEM(""))
	assert.Equal(t, "", normalizePEM(" \n\t\n"))
	assert.Equal(t,
		"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
		normalizePEM("\n  -----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----"))

	// Synthetic: a log sink cert field holding the client key next to the
	// certificate; only the certificate is passed on.
	assert.Equal(t,
		"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n",
		normalizePEM("-----BEGIN PRIVATE KEY-----\nAQ==\n-----END PRIVATE KEY-----\n"+
			"-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"+
			"-----BEGIN EC PRIVATE KEY-----\nAg==\n-----END EC PRIVATE KEY-----\n"))
	assert.Equal(t, "", normalizePEM("-----BEGIN RSA PRIVATE KEY-----\nAQ==\n-----END RSA PRIVATE KEY-----\n"))
}

func TestDomainCertificateIDs(t *testing.T) {
	// Synthetic: a global load balancer whose domains share, lack, or repeat
	// a certificate; no target showed this.
	ids := domainCertificateIDs([]*godo.LBDomain{
		{Name: "a.example.com", CertificateID: "cert-1"},
		nil,
		{Name: "b.example.com", IsManaged: true},
		{Name: "c.example.com", CertificateID: "cert-2"},
		{Name: "d.example.com", CertificateID: "cert-1"},
	})
	assert.Equal(t, []string{"cert-1", "cert-2"}, ids)

	assert.Empty(t, domainCertificateIDs(nil))
	assert.NotNil(t, domainCertificateIDs(nil))
}

func TestKubernetesClusterCA(t *testing.T) {
	assert.Equal(t, "", kubernetesClusterCA(nil))

	// Synthetic: the credentials body shape from the DigitalOcean API
	// reference, with the CA base64-encoded as the API sends it.
	const pem = "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"
	body := []byte(`{
		"server": "https://cluster.k8s.ondigitalocean.com",
		"certificate_authority_data": "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCkFBPT0KLS0tLS1FTkQgQ0VSVElGSUNBVEUtLS0tLQo=",
		"token": "secret-token",
		"expires_at": "2026-12-09T15:00:00Z"
	}`)
	var creds godo.KubernetesClusterCredentials
	require.NoError(t, json.Unmarshal(body, &creds))

	ca := kubernetesClusterCA(&creds)
	assert.Equal(t, pem, ca)
	assert.NotContains(t, ca, "secret-token")
}

func TestLoadBalancerCertificateIDs(t *testing.T) {
	// Synthetic: one certificate on a listener and on a domain, plus an
	// HTTP listener without one; the live account has no certificates.
	rules := []godo.ForwardingRule{
		{EntryProtocol: "https", EntryPort: 443, CertificateID: "cert-1"},
		{EntryProtocol: "http", EntryPort: 80},
	}
	got := loadBalancerCertificateIDs(rules, []string{"cert-2", "cert-1", ""})
	assert.Equal(t, map[string]struct{}{"cert-1": {}, "cert-2": {}}, got)

	assert.Empty(t, loadBalancerCertificateIDs(nil, nil))
}
