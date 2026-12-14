// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func TestCreationTimestampData(t *testing.T) {
	// Synthetic: an object without creationTimestamp, as in a manifest.
	t.Run("zero is null", func(t *testing.T) {
		d := creationTimestampData(metav1.Time{})
		assert.Nil(t, d.Value)
		assert.Equal(t, types.Nil, d.Type)
	})

	// Measured: creationTimestamp of the default namespace on minikube,
	// Kubernetes v1.37.0, 2026-12-03 (kubectl get ns default).
	t.Run("set timestamp is kept", func(t *testing.T) {
		want := time.Date(2026, 12, 2, 14, 41, 8, 0, time.UTC)
		d := creationTimestampData(metav1.NewTime(want))
		require.Equal(t, types.Time, d.Type)
		assert.True(t, want.Equal(*d.Value.(*time.Time)))
	})
}

// Synthetic: the workload-security fixture is a manifest without any
// creationTimestamp, so created must read as null rather than 0001-01-01.
func TestCreatedIsNullForManifestObjects(t *testing.T) {
	k8s := workloadSecurityK8s(t)
	d := deploymentByName(t, k8s, "hardened")
	created := d.GetCreated()
	require.NoError(t, created.Error)
	assert.Nil(t, created.Data)
}

// Synthetic: every object in the fixture lacks creationTimestamp, so created
// must read as null for each kind rather than as 0001-01-01.
func TestCreatedIsNullPerKind(t *testing.T) {
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{
			{Options: map[string]string{shared.OPTION_NAMESPACE: ""}},
		},
	}, manifest.WithManifestFile("./testdata/no_creation_timestamp.yaml"))
	require.NoError(t, err)
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn
	obj, err := NewResource(runtime, "k8s", nil)
	require.NoError(t, err)
	k8s := obj.(*mqlK8s)

	type created interface {
		GetCreated() *plugin.TValue[*time.Time]
	}
	tests := []struct {
		kind string
		list func() *plugin.TValue[[]any]
	}{
		{"ReplicationController", k8s.GetReplicationcontrollers},
		{"Event", k8s.GetEvents},
		{"CustomResourceDefinition", k8s.GetCustomResourceDefinitions},
		{"CSIDriver", k8s.GetCsiDrivers},
		{"ClusterTrustBundle", k8s.GetClusterTrustBundles},
		{"BackendTLSPolicy", k8s.GetBackendTLSPolicies},
		{"ListenerSet", k8s.GetListenerSets},
		{"MutatingAdmissionPolicy", k8s.GetMutatingAdmissionPolicies},
		{"MutatingAdmissionPolicyBinding", k8s.GetMutatingAdmissionPolicyBindings},
	}
	for _, tc := range tests {
		t.Run(tc.kind, func(t *testing.T) {
			list := tc.list()
			require.NoError(t, list.Error)
			require.Len(t, list.Data, 1)
			c := list.Data[0].(created).GetCreated()
			require.NoError(t, c.Error)
			assert.Nil(t, c.Data)
		})
	}

	t.Run("Node condition times", func(t *testing.T) {
		nodes := k8s.GetNodes()
		require.NoError(t, nodes.Error)
		require.Len(t, nodes.Data, 1)
		conds := nodes.Data[0].(*mqlK8sNode).GetConditions()
		require.NoError(t, conds.Error)
		require.Len(t, conds.Data, 1)
		c := conds.Data[0].(*mqlK8sNodeCondition)
		assert.Nil(t, c.GetLastHeartbeatTime().Data)
		assert.Nil(t, c.GetLastTransitionTime().Data)
	})
}
