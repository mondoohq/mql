// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
)

func backendTLSPoliciesFromManifest(t *testing.T) map[string]*mqlK8sBackendTLSPolicy {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile("testdata/backendtlspolicy.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}

	obj, err := CreateResource(runtime, "k8s", nil)
	require.NoError(t, err)
	list := obj.(*mqlK8s).GetBackendTLSPolicies()
	require.NoError(t, list.Error)

	out := map[string]*mqlK8sBackendTLSPolicy{}
	for _, x := range list.Data {
		p := x.(*mqlK8sBackendTLSPolicy)
		out[p.Namespace.Data+"/"+p.Name.Data] = p
	}
	return out
}

func TestBackendTLSPolicyFields(t *testing.T) {
	policies := backendTLSPoliciesFromManifest(t)
	require.Len(t, policies, 2)

	a := policies["team-a/backend-tls"]
	require.NotNil(t, a)
	assertValue(t, a.GetHostname(), "backend.team-a.svc", "hostname")
	assertNull(t, a.GetWellKnownCACertificates(), "wellKnownCACertificates")

	b := policies["team-b/backend-tls"]
	require.NotNil(t, b)
	assertValue(t, b.GetWellKnownCACertificates(), "System", "wellKnownCACertificates")
	sans := b.GetSubjectAltNames()
	require.NoError(t, sans.Error)
	require.Len(t, sans.Data, 2)
	assert.Equal(t, "Hostname", sans.Data[0].(map[string]any)["type"])
	assert.Equal(t, "spiffe://example.com/backend", sans.Data[1].(map[string]any)["uri"])
	assert.Equal(t, map[string]any{"example.com/min-tls-version": "1.3"}, b.GetOptions().Data)
}

func TestBackendTLSPolicyTargetRefs(t *testing.T) {
	policies := backendTLSPoliciesFromManifest(t)

	refs := policies["team-a/backend-tls"].GetTargetRefs()
	require.NoError(t, refs.Error)
	require.Len(t, refs.Data, 2)

	svcRef := refs.Data[0].(*mqlK8sBackendTLSPolicyTargetRef)
	assertValue(t, svcRef.GetSectionName(), "https", "sectionName")
	svc := svcRef.GetService()
	require.NoError(t, svc.Error)
	require.NotNil(t, svc.Data)
	assert.Equal(t, "team-a", svc.Data.Namespace.Data)

	// A ServiceImport is a valid target but not a core Service.
	importRef := refs.Data[1].(*mqlK8sBackendTLSPolicyTargetRef)
	assertNull(t, importRef.GetSectionName(), "sectionName")
	assertNull(t, importRef.GetService(), "service")

	// The same Service name in another namespace resolves there, not to the
	// first policy's Service.
	refsB := policies["team-b/backend-tls"].GetTargetRefs()
	require.NoError(t, refsB.Error)
	require.Len(t, refsB.Data, 1)
	svcB := refsB.Data[0].(*mqlK8sBackendTLSPolicyTargetRef).GetService()
	require.NoError(t, svcB.Error)
	require.NotNil(t, svcB.Data)
	assert.Equal(t, "team-b", svcB.Data.Namespace.Data)
}

func TestBackendTLSPolicyCaCertificateRefs(t *testing.T) {
	policies := backendTLSPoliciesFromManifest(t)

	refs := policies["team-a/backend-tls"].GetCaCertificateRefs()
	require.NoError(t, refs.Error)
	require.Len(t, refs.Data, 2)

	cm := refs.Data[0].(*mqlK8sBackendTLSPolicyCaCertificateRef).GetConfigMap()
	require.NoError(t, cm.Error)
	require.NotNil(t, cm.Data)
	assert.Equal(t, "backend-ca", cm.Data.Name.Data)

	assertNull(t, refs.Data[1].(*mqlK8sBackendTLSPolicyCaCertificateRef).GetConfigMap(), "configMap")
}

// Synthetic: a throwaway self-signed P-256 CA generated for this test.
const backendTestCAPEM = `-----BEGIN CERTIFICATE-----
MIIBZzCCAQ6gAwIBAgIUCrgKgszssjisu9Mcv9SIL+GPdkYwCgYIKoZIzj0EAwIw
GTEXMBUGA1UEAwwObXFsdi10ZXN0LXJvb3QwIBcNMjYxMjAzMTc0MjAzWhgPMjEy
NjExMDkxNzQyMDNaMBkxFzAVBgNVBAMMDm1xbHYtdGVzdC1yb290MFkwEwYHKoZI
zj0CAQYIKoZIzj0DAQcDQgAE54zJ+DgXMAlePCTRW9771tfnFlstMMY7WZq01hPI
S6O4SADPL6l5X8h2KnXxg9ljwmQqhqLQaqXB3s1VUmgapaMyMDAwHQYDVR0OBBYE
FM4nzA755F1ynMFaFvuYdsH7jPL3MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0E
AwIDRwAwRAIgcGj7ZAI7r+anKYkPIEvGMOrEiT80MMv//eEy2f83Rq0CIDUgOAm2
7ZJWrzq2/Fdm13bho25b1qSEfQD8MtEsgzwb
-----END CERTIFICATE-----
`

func TestCertificatePEMBlocks(t *testing.T) {
	t.Run("drops a block that does not parse and non-certificate blocks", func(t *testing.T) {
		// Synthetic: garbage in a CERTIFICATE block and a key block around a
		// valid certificate.
		raw := "-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n" +
			"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" + backendTestCAPEM
		out, err := certificatePEMBlocks(raw)
		require.NoError(t, err)
		assert.Equal(t, backendTestCAPEM, out)
	})

	t.Run("nothing usable", func(t *testing.T) {
		out, err := certificatePEMBlocks("not pem")
		require.NoError(t, err)
		assert.Equal(t, "", out)
	})
}
