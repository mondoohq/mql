// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
)

func csiDriversFromManifest(t *testing.T) map[string]*mqlK8sCsiDriver {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile("testdata/csidriver.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}

	obj, err := CreateResource(runtime, "k8s", nil)
	require.NoError(t, err)
	list := obj.(*mqlK8s).GetCsiDrivers()
	require.NoError(t, list.Error)

	out := map[string]*mqlK8sCsiDriver{}
	for _, x := range list.Data {
		d := x.(*mqlK8sCsiDriver)
		out[d.Name.Data] = d
	}
	return out
}

func TestCsiDriverFields(t *testing.T) {
	drivers := csiDriversFromManifest(t)
	require.Len(t, drivers, 3)

	d := drivers["secrets.mqlv.example.com"]
	require.NotNil(t, d)
	assertValue(t, d.GetAttachRequired(), false, "attachRequired")
	assertValue(t, d.GetPodInfoOnMount(), true, "podInfoOnMount")
	assertValue(t, d.GetFsGroupPolicy(), "File", "fsGroupPolicy")
	assert.Equal(t, []any{"Ephemeral"}, d.VolumeLifecycleModes.Data)
	assertValue(t, d.GetStorageCapacity(), false, "storageCapacity")
	assertValue(t, d.GetRequiresRepublish(), true, "requiresRepublish")
	assertValue(t, d.GetSeLinuxMount(), true, "seLinuxMount")
	assertValue(t, d.GetServiceAccountTokenInSecrets(), true, "serviceAccountTokenInSecrets")

	// A manifest that omits a field has not set it; only the API server
	// applies the defaults.
	bare := drivers["bare.mqlv.example.com"]
	require.NotNil(t, bare)
	assertNull(t, bare.GetAttachRequired(), "attachRequired")
	assertNull(t, bare.GetPodInfoOnMount(), "podInfoOnMount")
	assertNull(t, bare.GetFsGroupPolicy(), "fsGroupPolicy")
	assertNull(t, bare.GetStorageCapacity(), "storageCapacity")
	assertNull(t, bare.GetRequiresRepublish(), "requiresRepublish")
	assertNull(t, bare.GetSeLinuxMount(), "seLinuxMount")
	assertNull(t, bare.GetServiceAccountTokenInSecrets(), "serviceAccountTokenInSecrets")
	tokens := bare.GetTokenRequests()
	require.NoError(t, tokens.Error)
	assert.Empty(t, tokens.Data)
}

func TestCsiDriverTokenRequests(t *testing.T) {
	drivers := csiDriversFromManifest(t)

	tokens := func(name string) map[string]*mqlK8sCsiDriverTokenRequest {
		d := drivers[name]
		require.NotNil(t, d)
		list := d.GetTokenRequests()
		require.NoError(t, list.Error)
		out := map[string]*mqlK8sCsiDriverTokenRequest{}
		for _, x := range list.Data {
			tr := x.(*mqlK8sCsiDriverTokenRequest)
			out[tr.Audience.Data] = tr
		}
		return out
	}

	secrets := tokens("secrets.mqlv.example.com")
	require.Len(t, secrets, 2)
	assertValue(t, secrets["vault"].GetExpirationSeconds(), int64(600), "expirationSeconds")
	// An empty audience is a token for the API server's own audiences.
	require.Contains(t, secrets, "")
	assertNull(t, secrets[""].GetExpirationSeconds(), "expirationSeconds")

	// The same audience on another driver is a different token request and
	// must not be answered from the first driver's cache entry.
	other := tokens("other.mqlv.example.com")
	require.Len(t, other, 1)
	assertValue(t, other["vault"].GetExpirationSeconds(), int64(3600), "expirationSeconds")
}

// Synthetic: storage_edges.yaml has one volume of the registered driver, one of
// an unregistered driver, and one non-CSI volume.
func TestCsiDriverPersistentVolumes(t *testing.T) {
	runtime := storageEdgesRuntime(t)
	obj, err := NewResource(runtime, "k8s.csiDriver", map[string]*llx.RawData{"name": llx.StringData("ebs.csi.aws.com")})
	require.NoError(t, err)
	pvs := obj.(*mqlK8sCsiDriver).GetPersistentVolumes()
	require.NoError(t, pvs.Error)
	assert.Equal(t, []string{"pv-csi"}, mqlResourceNames(t, pvs.Data))
}
