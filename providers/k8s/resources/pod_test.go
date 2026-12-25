// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/utils/ptr"
)

func TestContainerStatusUserArgs(t *testing.T) {
	// Measured: minikube, Kubernetes v1.37.0, containerd 2.3.4, 2026-12-03; a
	// postgres container whose image runs as root.
	got := containerStatusUserArgs(&corev1.ContainerUser{Linux: &corev1.LinuxContainerUser{
		UID: 0, GID: 0, SupplementalGroups: []int64{0, 1, 2, 3, 4, 6, 10, 11, 20, 26, 27, 70},
	}})
	assert.Equal(t, int64(0), got["userUid"].Value)
	assert.Equal(t, int64(0), got["userGid"].Value)
	assert.Equal(t, []any{int64(0), int64(1), int64(2), int64(3), int64(4), int64(6), int64(10), int64(11), int64(20), int64(26), int64(27), int64(70)}, got["userSupplementalGroups"].Value)

	// Synthetic: a non-root identity with no supplemental groups reads an empty
	// list, not null.
	got = containerStatusUserArgs(&corev1.ContainerUser{Linux: &corev1.LinuxContainerUser{UID: 65532, GID: 65532}})
	assert.Equal(t, int64(65532), got["userUid"].Value)
	assert.Equal(t, int64(65532), got["userGid"].Value)
	assert.Equal(t, []any{}, got["userSupplementalGroups"].Value)

	// Measured: same cluster, a container still in ContainerCreating carries no
	// user (nil); an empty ContainerUser is synthetic. The fields are null,
	// never 0, which would read as root.
	for _, user := range []*corev1.ContainerUser{nil, {}} {
		got = containerStatusUserArgs(user)
		for _, k := range []string{"userUid", "userGid", "userSupplementalGroups"} {
			assert.Nil(t, got[k].Value, k)
		}
	}
}

// Synthetic: the webhook's object selector matches the label value "true"
// exactly, so "false" and an absent label do not opt in.
func TestPodUsesAzureWorkloadIdentity(t *testing.T) {
	pods := cloudIdentityK8s(t).GetPods()
	name := func(p *mqlK8sPod) string { return p.Name.Data }
	cases := map[string]bool{
		"azure-opted-in":     true,
		"azure-not-opted-in": false,
		"no-label":           false,
	}
	for pod, want := range cases {
		t.Run(pod, func(t *testing.T) {
			assertValue(t, findByName(t, pods, pod, name).GetUsesAzureWorkloadIdentity(), want, "usesAzureWorkloadIdentity")
		})
	}
}

const podOwnersFixture = "testdata/pod_owners.yaml"

func podOwnersPod(t *testing.T, runtime *plugin.Runtime, name string) *mqlK8sPod {
	t.Helper()
	obj, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"namespace": llx.StringData("owners"),
	})
	require.NoError(t, err)
	return obj.(*mqlK8sPod)
}

func assertNullField[T any](t *testing.T, name string, v *plugin.TValue[T], isNil bool) {
	t.Helper()
	require.NoError(t, v.Error, name)
	assert.True(t, isNil, "%s must be null", name)
	assert.True(t, v.State&plugin.StateIsNull != 0, "%s must have StateIsNull", name)
}

// Synthetic: a pod's owner accessors follow its controller reference by API
// group, controller flag and UID; no cluster was scanned for this.
func TestPodControllerOwners(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile(podOwnersFixture), map[string]string{shared.OPTION_NAMESPACE: ""})

	t.Run("StatefulSet of another API group", func(t *testing.T) {
		pod := podOwnersPod(t, runtime, "web-0")
		ss := pod.GetStatefulSet()
		assertNullField(t, "statefulSet", ss, ss.Data == nil)
	})

	t.Run("Job of another API group", func(t *testing.T) {
		pod := podOwnersPod(t, runtime, "train-worker-0")
		j := pod.GetJob()
		assertNullField(t, "job", j, j.Data == nil)
	})

	t.Run("non-controller reference listed first", func(t *testing.T) {
		pod := podOwnersPod(t, runtime, "api-1-abcde")
		rs := pod.GetReplicaSet()
		require.NoError(t, rs.Error)
		require.NotNil(t, rs.Data)
		assert.Equal(t, "api-1", rs.Data.Name.Data)
		d := pod.GetDeployment()
		require.NoError(t, d.Error)
		require.NotNil(t, d.Data)
		assert.Equal(t, "api", d.Data.Name.Data)
	})

	t.Run("owner recreated with a new UID", func(t *testing.T) {
		pod := podOwnersPod(t, runtime, "agent-old")
		ds := pod.GetDaemonSet()
		assertNullField(t, "daemonSet", ds, ds.Data == nil)

		obj, err := NewResource(runtime, "k8s.daemonset", map[string]*llx.RawData{
			"name":      llx.StringData("agent"),
			"namespace": llx.StringData("owners"),
		})
		require.NoError(t, err)
		pods := obj.(*mqlK8sDaemonset).GetPods()
		require.NoError(t, pods.Error)
		assert.Empty(t, mqlResourceNames(t, pods.Data), "the new DaemonSet does not list the pod either")
	})

	t.Run("mirror pod controlled by its Node", func(t *testing.T) {
		pod := podOwnersPod(t, runtime, "kube-apiserver-node-1")
		rs := pod.GetReplicaSet()
		assertNullField(t, "replicaSet", rs, rs.Data == nil)
		ss := pod.GetStatefulSet()
		assertNullField(t, "statefulSet", ss, ss.Data == nil)
		ds := pod.GetDaemonSet()
		assertNullField(t, "daemonSet", ds, ds.Data == nil)
		j := pod.GetJob()
		assertNullField(t, "job", j, j.Data == nil)
		rc := pod.GetReplicationController()
		assertNullField(t, "replicationController", rc, rc.Data == nil)
		d := pod.GetDeployment()
		assertNullField(t, "deployment", d, d.Data == nil)
	})
}

// Synthetic: a pod's serviceAccount resolves an empty name to the namespace's
// default account, as the admission controller would; no cluster was scanned.
func TestPodServiceAccount(t *testing.T) {
	rt := serviceAccountResolutionRuntime(t)
	pod := func(name string) *mqlK8sPod {
		obj, err := NewResource(rt, "k8s.pod", map[string]*llx.RawData{
			"name":      llx.StringData(name),
			"namespace": llx.StringData("team"),
		})
		require.NoError(t, err)
		return obj.(*mqlK8sPod)
	}

	unnamed := pod("pod-unnamed").GetServiceAccount()
	require.NoError(t, unnamed.Error)
	require.NotNil(t, unnamed.Data)
	assert.Equal(t, "default", unnamed.Data.GetName().Data)

	deprecated := pod("pod-deprecated").GetServiceAccount()
	require.NoError(t, deprecated.Error)
	require.NotNil(t, deprecated.Data)
	assert.Equal(t, "legacy", deprecated.Data.GetName().Data)

	missing := pod("pod-missing").GetServiceAccount()
	assertNullField(t, "serviceAccount", missing, missing.Data == nil)
}

// Synthetic: claims named in the spec, claims generated from a template that
// only the status records, a status entry without a claim, and a claim named
// in both places.
func TestPodResourceClaimNames(t *testing.T) {
	pod := &corev1.Pod{
		Spec: corev1.PodSpec{ResourceClaims: []corev1.PodResourceClaim{
			{Name: "gpu", ResourceClaimName: ptr.To("shared-gpu")},
			{Name: "nic", ResourceClaimTemplateName: ptr.To("nic-template")},
			{Name: "empty", ResourceClaimName: ptr.To("")},
		}},
		Status: corev1.PodStatus{ResourceClaimStatuses: []corev1.PodResourceClaimStatus{
			{Name: "nic", ResourceClaimName: ptr.To("app-nic-x7k2p")},
			{Name: "unneeded"},
			{Name: "gpu", ResourceClaimName: ptr.To("shared-gpu")},
		}},
	}
	assert.Equal(t, []string{"shared-gpu", "app-nic-x7k2p"}, podResourceClaimNames(pod))
	assert.Equal(t, []string{}, podResourceClaimNames(&corev1.Pod{}))
}

// Synthetic: storage_edges.yaml pod with a claim volume, an ephemeral volume, a
// volume naming a missing claim, and DRA claims from spec and status.
func TestPodClaims(t *testing.T) {
	runtime := storageEdgesRuntime(t)
	obj, err := NewResource(runtime, "k8s.pod", map[string]*llx.RawData{
		"name":      llx.StringData("scratch"),
		"namespace": llx.StringData("apps"),
	})
	require.NoError(t, err)
	pod := obj.(*mqlK8sPod)

	pvcs := pod.GetPersistentVolumeClaims()
	require.NoError(t, pvcs.Error)
	assert.Equal(t, []string{"apps/data-web-0", "apps/scratch-cache"}, mqlResourceNames(t, pvcs.Data))

	claims := pod.GetResourceClaims()
	require.NoError(t, claims.Error)
	assert.Equal(t, []string{"apps/scratch-nic-x7k2p", "apps/shared-gpu"}, mqlResourceNames(t, claims.Data))
}

// Synthetic: the mirror of a static pod carries the config.mirror annotation,
// and nothing in its spec turns the token off.
func TestStaticPodMountsNoServiceAccountToken(t *testing.T) {
	const pod = `apiVersion: v1
kind: Pod
metadata:
  name: %s
  annotations: {%s: "3f1c"}
spec:
  containers: [{name: main, image: registry.example.com/main:1}]
`
	content := fmt.Sprintf(pod, "static", "kubernetes.io/config.mirror") + "---\n" + fmt.Sprintf(pod, "plain", "example.com/note")
	root, err := k8sRoot(manifestRuntime(t, manifest.WithManifestContent([]byte(content))))
	require.NoError(t, err)
	pods := root.GetPods()
	require.NoError(t, pods.Error)
	require.Len(t, pods.Data, 2)
	assert.False(t, pods.Data[0].(*mqlK8sPod).GetAutomountServiceAccountToken().Data)
	assert.True(t, pods.Data[1].(*mqlK8sPod).GetAutomountServiceAccountToken().Data)
}
