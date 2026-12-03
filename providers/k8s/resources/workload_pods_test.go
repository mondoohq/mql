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
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func loadWorkloadPodsRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Options: map[string]string{}}},
	}, manifest.WithManifestFile("./testdata/workload_pods.yaml"))
	require.NoError(t, err)
	return &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}, Connection: conn}
}

// Fixture cases are labelled in testdata/workload_pods.yaml: the web,
// web-canary, db and db-replica objects are measured, web-orphan and legacy
// are synthetic.
func TestWorkloadPods(t *testing.T) {
	runtime := loadWorkloadPodsRuntime(t)

	podsOf := func(t *testing.T, kind, name string) []string {
		t.Helper()
		obj, err := NewResource(runtime, kind, map[string]*llx.RawData{
			"name":      llx.StringData(name),
			"namespace": llx.StringData("prod"),
		})
		require.NoError(t, err)
		var pods *plugin.TValue[[]any]
		switch r := obj.(type) {
		case *mqlK8sDeployment:
			pods = r.GetPods()
		case *mqlK8sStatefulset:
			pods = r.GetPods()
		case *mqlK8sReplicaset:
			pods = r.GetPods()
		default:
			t.Fatalf("unexpected kind %s", kind)
		}
		require.NoError(t, pods.Error)
		return mqlResourceNames(t, pods.Data)
	}

	t.Run("deployment excludes pods of an overlapping deployment", func(t *testing.T) {
		assert.ElementsMatch(t, []string{"web-7b679cb5d9-qlc6r", "web-orphan"}, podsOf(t, "k8s.deployment", "web"))
	})

	t.Run("narrower deployment keeps its own pods", func(t *testing.T) {
		assert.Equal(t, []string{"web-canary-c4f9ccf9b-25jtn"}, podsOf(t, "k8s.deployment", "web-canary"))
	})

	t.Run("statefulset excludes pods of an overlapping statefulset", func(t *testing.T) {
		assert.Equal(t, []string{"db-0"}, podsOf(t, "k8s.statefulset", "db"))
	})

	t.Run("replicaset", func(t *testing.T) {
		assert.Equal(t, []string{"web-7b679cb5d9-qlc6r"}, podsOf(t, "k8s.replicaset", "web-7b679cb5d9"))
	})

	t.Run("manifest without UIDs falls back to the selector", func(t *testing.T) {
		assert.Equal(t, []string{"legacy-pod"}, podsOf(t, "k8s.deployment", "legacy"))
	})
}

// Synthetic: a pod or ReplicaSet whose object cannot be read must fail the
// accessor, not drop the pod from the workload.
func TestWorkloadPodsUndecodableObjects(t *testing.T) {
	deploymentPods := func(t *testing.T, runtime *plugin.Runtime) *plugin.TValue[[]any] {
		t.Helper()
		obj, err := NewResource(runtime, "k8s.deployment", map[string]*llx.RawData{
			"name":      llx.StringData("web"),
			"namespace": llx.StringData("prod"),
		})
		require.NoError(t, err)
		return obj.(*mqlK8sDeployment).GetPods()
	}
	k8sRoot := func(t *testing.T, runtime *plugin.Runtime) *mqlK8s {
		t.Helper()
		o, err := CreateResource(runtime, "k8s", map[string]*llx.RawData{})
		require.NoError(t, err)
		return o.(*mqlK8s)
	}

	t.Run("pod", func(t *testing.T) {
		runtime := loadWorkloadPodsRuntime(t)
		pods := k8sRoot(t, runtime).GetPods()
		require.NoError(t, pods.Error)
		for _, item := range pods.Data {
			if p := item.(*mqlK8sPod); p.Name.Data == "web-7b679cb5d9-qlc6r" {
				// Resolve the labels first so the selector still matches.
				require.NoError(t, p.GetLabels().Error)
				p.obj = &corev1.ConfigMap{}
			}
		}
		assert.Error(t, deploymentPods(t, runtime).Error)
	})

	t.Run("replicaset", func(t *testing.T) {
		runtime := loadWorkloadPodsRuntime(t)
		rss := k8sRoot(t, runtime).GetReplicasets()
		require.NoError(t, rss.Error)
		for _, item := range rss.Data {
			if r := item.(*mqlK8sReplicaset); r.Name.Data == "web-7b679cb5d9" {
				r.obj = &corev1.ConfigMap{}
			}
		}
		assert.Error(t, deploymentPods(t, runtime).Error)
	})
}

// Synthetic: ownerReference shapes the API allows but the fixture lacks.
func TestPodOwnedBy(t *testing.T) {
	yes, no := true, false
	owners := map[types.UID]struct{}{"a": {}}

	assert.True(t, podOwnedBy(nil, owners), "no references: orphan, matched by selector")
	assert.True(t, podOwnedBy([]metav1.OwnerReference{{UID: "a", Controller: &yes}}, owners))
	assert.False(t, podOwnedBy([]metav1.OwnerReference{{UID: "b", Controller: &yes}}, owners))
	assert.True(t, podOwnedBy([]metav1.OwnerReference{{UID: "b", Controller: &no}}, owners),
		"a non-controller reference does not claim the pod")
	assert.True(t, podOwnedBy([]metav1.OwnerReference{{UID: "b"}}, owners),
		"a reference with controller unset does not claim the pod")
	assert.False(t, podOwnedBy([]metav1.OwnerReference{{UID: "b"}, {UID: "c", Controller: &yes}}, owners),
		"the controller reference decides even when it is not the first")
}

func TestDirectOwners(t *testing.T) {
	assert.Nil(t, directOwners(""), "no UID disables the ownership check")
	assert.Equal(t, map[types.UID]struct{}{"x": {}}, directOwners("x"))
}
