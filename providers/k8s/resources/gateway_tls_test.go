// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
)

func TestGatewayTLSListeners(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/gateway_tls.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	gateway := func(name string) *mqlK8sGateway {
		obj, err := NewResource(runtime, "k8s.gateway", map[string]*llx.RawData{
			"name":      llx.StringData(name),
			"namespace": llx.StringData("infra"),
		})
		require.NoError(t, err)
		return obj.(*mqlK8sGateway)
	}
	edge := gateway("edge")

	listeners := edge.GetTlsListeners()
	require.NoError(t, listeners.Error)
	// The HTTP listener has no tls block and is left out.
	require.Len(t, listeners.Data, 2)

	https := listeners.Data[0].(*mqlK8sGatewayTlsListener)
	assert.Equal(t, "https", https.Name.Data)
	assert.Equal(t, "www.example.com", https.Hostname.Data)
	assert.Equal(t, int64(443), https.Port.Data)
	assert.Equal(t, "HTTPS", https.Protocol.Data)
	assert.Equal(t, "Terminate", https.Mode.Data, "an unset mode is Terminate")
	assert.Equal(t, map[string]any{"example.com/min-tls-version": "1.3"}, https.Options.Data)

	// The local Secret and the Secret in another namespace resolve; the
	// missing Secret and the reference to another kind are left out. The
	// Secret of the same name in another namespace is not picked up.
	secrets := https.GetCertificateSecrets()
	require.NoError(t, secrets.Error)
	assert.Equal(t, []string{"infra/www-example-com", "certs/shared-cert"}, namespacedNames(t, secrets))

	passthrough := listeners.Data[1].(*mqlK8sGatewayTlsListener)
	assert.Equal(t, "Passthrough", passthrough.Mode.Data)
	assert.Empty(t, passthrough.Options.Data)
	empty := passthrough.GetCertificateSecrets()
	require.NoError(t, empty.Error)
	assert.Empty(t, empty.Data)

	backend := edge.GetBackendClientCertificateSecret()
	require.NoError(t, backend.Error)
	require.NotNil(t, backend.Data)
	assert.Equal(t, "backend-client", backend.Data.Name.Data)

	plain := gateway("plain")
	plainListeners := plain.GetTlsListeners()
	require.NoError(t, plainListeners.Error)
	assert.Empty(t, plainListeners.Data)
	plainBackend := plain.GetBackendClientCertificateSecret()
	require.NoError(t, plainBackend.Error)
	assert.Nil(t, plainBackend.Data)
}

func TestFrontendCACertificateRefs(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/gateway_tls.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	obj, err := NewResource(runtime, "k8s.gateway", map[string]*llx.RawData{
		"name":      llx.StringData("edge"),
		"namespace": llx.StringData("infra"),
	})
	require.NoError(t, err)

	// Synthetic: the ConfigMap named by the default and by port 443 is listed
	// once, in the Gateway's namespace; the Secret keeps its own namespace.
	assert.Equal(t, []objectKey{
		{kind: "ConfigMap", namespace: "infra", name: "client-ca"},
		{kind: "Secret", namespace: "certs", name: "partner-ca"},
	}, frontendCACertificateRefs(obj.(*mqlK8sGateway).obj))
}
