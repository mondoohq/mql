// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func ctrlRef(apiVersion, kind, name string) metav1.OwnerReference {
	yes := true
	return metav1.OwnerReference{APIVersion: apiVersion, Kind: kind, Name: name, Controller: &yes}
}

func ownedPod(name string, refs ...metav1.OwnerReference) *corev1.Pod {
	return &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "shop", OwnerReferences: refs}}
}

// lookupOf answers for the objects in objs, keyed "<kind>/<name>".
func lookupOf(objs map[string][]metav1.OwnerReference) ownerRefsLookup {
	return func(kind, namespace, name string) ([]metav1.OwnerReference, bool) {
		if namespace != "shop" {
			return nil, false
		}
		refs, ok := objs[kind+"/"+name]
		return refs, ok
	}
}

// Synthetic: the owner chains Kubernetes controllers build; no cluster was
// read for these.
func TestTopLevelOwner(t *testing.T) {
	lookup := lookupOf(map[string][]metav1.OwnerReference{
		"ReplicaSet/web-7d9f":   {ctrlRef("apps/v1", "Deployment", "web")},
		"ReplicaSet/orphan-1a2": nil,
		"Job/backup-2900":       {ctrlRef("batch/v1", "CronJob", "backup")},
		"Job/once":              nil,
	})
	tests := []struct {
		name string
		pod  *corev1.Pod
		want workloadRef
	}{
		{"deployment through its replicaset", ownedPod("web-7d9f-x", ctrlRef("apps/v1", "ReplicaSet", "web-7d9f")), workloadRef{"Deployment", "shop", "web"}},
		{"cronjob through its job", ownedPod("backup-2900-x", ctrlRef("batch/v1", "Job", "backup-2900")), workloadRef{"CronJob", "shop", "backup"}},
		{"job without a cronjob", ownedPod("once-x", ctrlRef("batch/v1", "Job", "once")), workloadRef{"Job", "shop", "once"}},
		{"replicaset without a deployment", ownedPod("orphan-1a2-x", ctrlRef("apps/v1", "ReplicaSet", "orphan-1a2")), workloadRef{"ReplicaSet", "shop", "orphan-1a2"}},
		{"replicaset not in the list stops there", ownedPod("gone-x", ctrlRef("apps/v1", "ReplicaSet", "gone")), workloadRef{"ReplicaSet", "shop", "gone"}},
		{"daemonset", ownedPod("agent-x", ctrlRef("apps/v1", "DaemonSet", "agent")), workloadRef{"DaemonSet", "shop", "agent"}},
		{"statefulset", ownedPod("db-0", ctrlRef("apps/v1", "StatefulSet", "db")), workloadRef{"StatefulSet", "shop", "db"}},
		{"bare pod", ownedPod("debug"), workloadRef{"Pod", "shop", "debug"}},
		{"a statefulset of another api group is not modeled", ownedPod("kruise-0", ctrlRef("apps.kruise.io/v1beta1", "StatefulSet", "db")), workloadRef{"Pod", "shop", "kruise-0"}},
		{"an owner that is not the controller", ownedPod("gc-x", metav1.OwnerReference{APIVersion: "apps/v1", Kind: "ReplicaSet", Name: "web-7d9f"}), workloadRef{"Pod", "shop", "gc-x"}},
		{"an operator's custom resource", ownedPod("op-x", ctrlRef("example.com/v1", "Database", "db")), workloadRef{"Pod", "shop", "op-x"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, topLevelOwner(tt.pod, lookup))
		})
	}

	t.Run("no lookup stops at the replicaset", func(t *testing.T) {
		pod := ownedPod("web-7d9f-x", ctrlRef("apps/v1", "ReplicaSet", "web-7d9f"))
		assert.Equal(t, workloadRef{"ReplicaSet", "shop", "web-7d9f"}, topLevelOwner(pod, nil))
	})
}

// Synthetic: the anchor id is the id getContainers gives the workload's
// k8s.container resource, so cross-asset traversal finds it.
func TestWorkloadRefContainerAnchorID(t *testing.T) {
	assert.Equal(t, "deployment:shop:web/app", workloadRef{"Deployment", "shop", "web"}.containerAnchorID("app"))
	assert.Equal(t, "pod:shop:debug/c", workloadRef{"Pod", "shop", "debug"}.containerAnchorID("c"))
}

// Synthetic: container statuses as the API reports them; no cluster was read.
func TestPodImageRuns(t *testing.T) {
	const ownerID = "//platformid.api.mondoo.app/runtime/k8s/uid/cluster-uid/namespace/shop/deployments/name/web"
	app := "registry.example.com/shop/app@" + claimTestDigest
	pod := &corev1.Pod{
		Status: corev1.PodStatus{
			InitContainerStatuses: []corev1.ContainerStatus{
				{Name: "migrate", Image: "registry.example.com/shop/app:1.2", ImageID: app},
			},
			ContainerStatuses: []corev1.ContainerStatus{
				{Name: "app", Image: "registry.example.com/shop/app:1.2", ImageID: "docker-pullable://" + app},
				{Name: "sidecar", Image: "envoy:1.30", ImageID: ""},                  // not started: no digest
				{Name: "local", Image: "local:dev", ImageID: claimTestDigest},        // imagePullPolicy: Never
				{Name: "", Image: "registry.example.com/shop/app:1.2", ImageID: app}, // no name: no anchor
			},
		},
	}
	runs := podImageRuns(pod, workloadRef{"Deployment", "shop", "web"}, ownerID)

	require.Len(t, runs, 1, "only digest-resolved images get edges")
	edges := runs[app]
	require.Len(t, edges, 2, "one edge per container that runs the image")
	got := map[string]string{}
	for _, e := range edges {
		require.NoError(t, e.Validate())
		assert.Equal(t, []string{ownerID}, e.GetAsset().GetPlatformIds())
		assert.True(t, e.Traversable())
		assert.Equal(t, inventory.RelationshipKindAnchored, e.GetKind())
		got[e.GetResourceId()] = e.GetResourceType()
	}
	assert.Equal(t, map[string]string{
		"deployment:shop:web/migrate": "k8s.initContainer",
		"deployment:shop:web/app":     "k8s.container",
	}, got)
}

// Synthetic: a pod spec without a status names images by tag only.
func TestPodImageRunsWithoutStatus(t *testing.T) {
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app", Image: "nginx:1.25"}}}}
	assert.Empty(t, podImageRuns(pod, workloadRef{"Pod", "shop", "p"}, "//platformid.api.mondoo.app/x"))
}
