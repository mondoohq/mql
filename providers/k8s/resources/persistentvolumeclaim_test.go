// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Synthetic: claim volumes, generic ephemeral volumes (<pod>-<volume>) and
// other volume types.
func TestPodClaimKeys(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "app", Namespace: "team-a"},
		Spec: corev1.PodSpec{Volumes: []corev1.Volume{
			{Name: "data", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{ClaimName: "data"}}},
			{Name: "cache", VolumeSource: corev1.VolumeSource{Ephemeral: &corev1.EphemeralVolumeSource{}}},
			{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
			{Name: "unnamed", VolumeSource: corev1.VolumeSource{PersistentVolumeClaim: &corev1.PersistentVolumeClaimVolumeSource{}}},
		}},
	}
	assert.Equal(t, []string{"team-a/data", "team-a/app-cache"}, podClaimKeys(pod))
	assert.Equal(t, []string{}, podClaimKeys(&corev1.Pod{}))
}

// Synthetic: a claim lists the pods that mount it once each, an ephemeral
// claim lists its pod, and a claim of the same name in another namespace gets
// none of these.
func TestPersistentVolumeClaimPods(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/persistentvolumeclaim_pods.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	cases := []struct {
		namespace, name string
		want            []string
	}{
		{"team-a", "data", []string{"writer", "reader"}},
		{"team-a", "scratch-cache", []string{"scratch"}},
		{"team-a", "unused", []string{}},
		{"team-b", "data", []string{"writer"}},
	}
	for _, tc := range cases {
		t.Run(tc.namespace+"/"+tc.name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.persistentvolumeclaim", map[string]*llx.RawData{
				"name":      llx.StringData(tc.name),
				"namespace": llx.StringData(tc.namespace),
			})
			require.NoError(t, err)
			pods := obj.(*mqlK8sPersistentvolumeclaim).GetPods()
			require.NoError(t, pods.Error)
			got := []string{}
			for _, p := range pods.Data {
				pod := p.(*mqlK8sPod)
				assert.Equal(t, tc.namespace, pod.Namespace.Data)
				got = append(got, pod.Name.Data)
			}
			assert.ElementsMatch(t, tc.want, got)
		})
	}
}

// Synthetic: a claim whose volume points back at it, a pre-bound claim whose
// volume has a claimRef without a UID, and two claims that name a volume bound
// to another claim (another name, and the same name in another namespace).
func TestPersistentVolumeClaimVolume(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/persistentvolume_claims.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	cases := []struct {
		namespace, name string
		wantVolume      string // empty: null
	}{
		{"apps", "data-web-0", "pv-web"},
		{"apps", "data-db-0", "pv-prebound"},
		{"apps", "data-stray", ""},
		{"other", "data-web-0", ""},
	}
	for _, tc := range cases {
		t.Run(tc.namespace+"/"+tc.name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.persistentvolumeclaim", map[string]*llx.RawData{
				"name":      llx.StringData(tc.name),
				"namespace": llx.StringData(tc.namespace),
			})
			require.NoError(t, err)
			vol := obj.(*mqlK8sPersistentvolumeclaim).GetVolume()
			require.NoError(t, vol.Error)
			if tc.wantVolume == "" {
				assert.Nil(t, vol.Data)
				assert.NotZero(t, vol.State&plugin.StateIsNull)
				return
			}
			require.NotNil(t, vol.Data)
			assert.Equal(t, tc.wantVolume, vol.Data.Name.Data)
		})
	}
}
