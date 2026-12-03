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

func TestClusterTrustBundlesFromManifest(t *testing.T) {
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile("testdata/clustertrustbundle.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}

	obj, err := CreateResource(runtime, "k8s", nil)
	require.NoError(t, err)
	list := obj.(*mqlK8s).GetClusterTrustBundles()
	require.NoError(t, list.Error)
	require.Len(t, list.Data, 2)

	byName := map[string]*mqlK8sClusterTrustBundle{}
	for _, x := range list.Data {
		b := x.(*mqlK8sClusterTrustBundle)
		byName[b.Name.Data] = b
	}

	signed := byName["example.com:mqlv:roots"]
	require.NotNil(t, signed)
	assert.Equal(t, "example.com/mqlv", signed.SignerName.Data)
	assert.Contains(t, signed.TrustBundle.Data, "BEGIN CERTIFICATE")
	assert.Len(t, parsePEMCertificates([]byte(signed.TrustBundle.Data)), 1)

	plain := byName["plain-roots"]
	require.NotNil(t, plain)
	assert.Equal(t, "", plain.SignerName.Data)
	assert.NotEqual(t, signed.Id.Data, plain.Id.Data)
}

func TestClusterTrustBundlesFromPreV1Manifest(t *testing.T) {
	runtime := newManifestRuntime(t, "./testdata/clustertrustbundle-v1beta1.yaml")
	obj, err := CreateResource(runtime, "k8s", nil)
	require.NoError(t, err)
	list := obj.(*mqlK8s).GetClusterTrustBundles()
	require.NoError(t, list.Error)
	// Synthetic: beta-roots appears as v1beta1 and again as v1alpha1, and is
	// listed once with the values of the first object.
	require.Len(t, list.Data, 2)

	byName := map[string]*mqlK8sClusterTrustBundle{}
	for _, x := range list.Data {
		b := x.(*mqlK8sClusterTrustBundle)
		byName[b.Name.Data] = b
	}

	beta := byName["beta-roots"]
	require.NotNil(t, beta)
	assert.Equal(t, "ClusterTrustBundle", beta.Kind.Data)
	assert.Equal(t, "example.com/mqlv-beta", beta.SignerName.Data)
	assert.Len(t, parsePEMCertificates([]byte(beta.TrustBundle.Data)), 1)

	alpha := byName["alpha-roots"]
	require.NotNil(t, alpha)
	assert.Equal(t, "example.com/mqlv-alpha", alpha.SignerName.Data)
	assert.Len(t, parsePEMCertificates([]byte(alpha.TrustBundle.Data)), 1)
}
