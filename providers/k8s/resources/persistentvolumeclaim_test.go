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
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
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

// storageEdgesRuntime loads testdata/storage_edges.yaml across all namespaces.
func storageEdgesRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	return manifestRuntime(t, manifest.WithManifestFile("testdata/storage_edges.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
}

func storageEdgesClaim(t *testing.T, runtime *plugin.Runtime, namespace, name string) *mqlK8sPersistentvolumeclaim {
	t.Helper()
	obj, err := NewResource(runtime, "k8s.persistentvolumeclaim", map[string]*llx.RawData{
		"name":      llx.StringData(name),
		"namespace": llx.StringData(namespace),
	})
	require.NoError(t, err)
	return obj.(*mqlK8sPersistentvolumeclaim)
}

// Synthetic: claim names the StatefulSet controller does and does not produce.
func TestIsStatefulSetClaimName(t *testing.T) {
	cases := []struct {
		name, template, set string
		want                bool
	}{
		{"data-web-0", "data", "web", true},
		{"data-web-12", "data", "web", true},
		{"data-web-1-0", "data", "web-1", true},
		// the remainder after data-web- is "1-0", not an ordinal
		{"data-web-1-0", "data", "web", false},
		{"data-web-cache", "data", "web", false},
		{"data-web-", "data", "web", false},
		{"data-web-01", "data", "web", false},
		{"data-web--1", "data", "web", false},
		{"data-web-0", "dat", "a-web", false},
		{"data-web-0", "", "web", false},
		{"data-web-0", "data", "", false},
	}
	for _, tc := range cases {
		assert.Equal(t, tc.want, isStatefulSetClaimName(tc.name, tc.template, tc.set), "%s as %s/%s", tc.name, tc.template, tc.set)
	}
}

func testStatefulSet(name, uid string, selector map[string]string, templates ...string) *appsv1.StatefulSet {
	s := &appsv1.StatefulSet{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "apps", UID: types.UID(uid)}}
	if selector != nil {
		s.Spec.Selector = &metav1.LabelSelector{MatchLabels: selector}
	}
	for _, t := range templates {
		s.Spec.VolumeClaimTemplates = append(s.Spec.VolumeClaimTemplates, corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: t}})
	}
	return s
}

// Synthetic: owner references, unambiguous and ambiguous name splits, and the
// selector labels that break a tie.
func TestClaimStatefulSet(t *testing.T) {
	web := testStatefulSet("web", "", map[string]string{"app": "web"}, "data")
	web1 := testStatefulSet("web-1", "", map[string]string{"app": "web-1"}, "data")
	// template "a-b" of "c" and template "a" of "b-c" both produce a-b-c-0
	c := testStatefulSet("c", "", map[string]string{"app": "c"}, "a-b")
	bc := testStatefulSet("b-c", "", map[string]string{"app": "b-c"}, "a")
	owned := testStatefulSet("owned", "uid-1", nil, "logs")
	sets := []*appsv1.StatefulSet{web, web1, c, bc, owned}

	claim := func(name string, labels map[string]string, owners ...metav1.OwnerReference) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: "apps", Labels: labels, OwnerReferences: owners}}
	}
	stsRef := func(name, uid string) metav1.OwnerReference {
		return metav1.OwnerReference{APIVersion: "apps/v1", Kind: "StatefulSet", Name: name, UID: types.UID(uid)}
	}

	cases := []struct {
		desc  string
		claim *corev1.PersistentVolumeClaim
		want  int
	}{
		{"plain name", claim("data-web-0", nil), 0},
		{"set name ending in a number", claim("data-web-1-0", nil), 1},
		{"non-numeric ordinal", claim("data-web-cache", nil), -1},
		{"no template matches", claim("logs-web-0", nil), -1},
		{"ambiguous split without labels", claim("a-b-c-0", nil), -1},
		{"ambiguous split broken by selector labels", claim("a-b-c-0", map[string]string{"app": "b-c"}), 3},
		{"owner reference wins over the name", claim("data-web-0", nil, stsRef("owned", "uid-1")), 4},
		{"owner reference without a UID", claim("anything", nil, stsRef("owned", "")), 4},
		{"owner reference to a recreated set", claim("logs-owned-0", nil, stsRef("owned", "uid-2")), -1},
		{"owner reference to a missing set", claim("data-web-0", nil, stsRef("gone", "")), -1},
		{"owner reference of another group", claim("data-web-0", nil, metav1.OwnerReference{APIVersion: "example.com/v1", Kind: "StatefulSet", Name: "owned"}), 0},
	}
	for _, tc := range cases {
		t.Run(tc.desc, func(t *testing.T) {
			assert.Equal(t, tc.want, claimStatefulSet(tc.claim, sets))
		})
	}
	assert.Equal(t, -1, claimStatefulSet(claim("data-web-0", nil), nil))
}

// Synthetic: statefulSet and pod resolved from storage_edges.yaml.
func TestPersistentVolumeClaimStatefulSetAndPod(t *testing.T) {
	runtime := storageEdgesRuntime(t)
	cases := []struct {
		namespace, name string
		wantSet         string // empty: null
		wantPod         string // empty: null
	}{
		{"apps", "data-web-0", "web", ""},
		{"apps", "data-web-1-0", "web-1", ""},
		{"apps", "data-web-cache", "", ""},
		{"apps", "logs-retained-3", "retained", ""},
		{"apps", "scratch-cache", "", "scratch"},
		{"other", "data-web-0", "", ""},
	}
	for _, tc := range cases {
		t.Run(tc.namespace+"/"+tc.name, func(t *testing.T) {
			c := storageEdgesClaim(t, runtime, tc.namespace, tc.name)
			set := c.GetStatefulSet()
			require.NoError(t, set.Error)
			if tc.wantSet == "" {
				assert.Nil(t, set.Data)
				assert.NotZero(t, set.State&plugin.StateIsNull)
			} else {
				require.NotNil(t, set.Data)
				assert.Equal(t, tc.wantSet, set.Data.Name.Data)
				assert.Equal(t, tc.namespace, set.Data.Namespace.Data)
			}
			pod := c.GetPod()
			require.NoError(t, pod.Error)
			if tc.wantPod == "" {
				assert.Nil(t, pod.Data)
				assert.NotZero(t, pod.State&plugin.StateIsNull)
			} else {
				require.NotNil(t, pod.Data)
				assert.Equal(t, tc.wantPod, pod.Data.Name.Data)
			}
		})
	}
}
