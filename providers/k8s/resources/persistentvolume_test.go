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
	"k8s.io/apimachinery/pkg/types"
)

func pvWithSource(src corev1.PersistentVolumeSource) *mqlK8sPersistentvolume {
	pv := &mqlK8sPersistentvolume{}
	pv.obj = &corev1.PersistentVolume{Spec: corev1.PersistentVolumeSpec{PersistentVolumeSource: src}}
	return pv
}

func TestPersistentVolumeSourceType(t *testing.T) {
	cases := []struct {
		name string
		src  corev1.PersistentVolumeSource
		want string
	}{
		// Measured: minikube, Kubernetes v1.37.0, 2026-12-03.
		{"csi", corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: "hostpath.csi.k8s.io"}}, "csi"},
		{"hostPath", corev1.PersistentVolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc"}}, "hostPath"},
		{"local", corev1.PersistentVolumeSource{Local: &corev1.LocalVolumeSource{Path: "/mnt/disks/ssd1"}}, "local"},
		{"nfs", corev1.PersistentVolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs.example.com"}}, "nfs"},
		// Synthetic: cloud and network block sources; no cluster here had them.
		{"awsElasticBlockStore", corev1.PersistentVolumeSource{AWSElasticBlockStore: &corev1.AWSElasticBlockStoreVolumeSource{}}, "awsElasticBlockStore"},
		{"gcePersistentDisk", corev1.PersistentVolumeSource{GCEPersistentDisk: &corev1.GCEPersistentDiskVolumeSource{}}, "gcePersistentDisk"},
		{"iscsi", corev1.PersistentVolumeSource{ISCSI: &corev1.ISCSIPersistentVolumeSource{}}, "iscsi"},
		{"storageos", corev1.PersistentVolumeSource{StorageOS: &corev1.StorageOSPersistentVolumeSource{}}, "storageos"},
		// Synthetic: a hand-written manifest with no source.
		{"none", corev1.PersistentVolumeSource{}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := pvWithSource(tc.src).sourceType()
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestPersistentVolumeHostPath(t *testing.T) {
	// Measured: minikube, Kubernetes v1.37.0, 2026-12-03 (hostPath with type).
	dirOrCreate := corev1.HostPathDirectoryOrCreate
	pv := pvWithSource(corev1.PersistentVolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/var/lib/mqlv", Type: &dirOrCreate}})
	path, err := pv.hostPath()
	require.NoError(t, err)
	assert.Equal(t, "/var/lib/mqlv", path)
	typ, err := pv.hostPathType()
	require.NoError(t, err)
	assert.Equal(t, "DirectoryOrCreate", typ)
	assert.False(t, pv.HostPathType.IsNull())

	// Synthetic: hostPath without a type reads empty, not null.
	pv = pvWithSource(corev1.PersistentVolumeSource{HostPath: &corev1.HostPathVolumeSource{Path: "/etc"}})
	typ, err = pv.hostPathType()
	require.NoError(t, err)
	assert.Equal(t, "", typ)
	assert.False(t, pv.HostPathType.IsNull())

	// Measured: a csi volume has no host path.
	pv = pvWithSource(corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{Driver: "hostpath.csi.k8s.io"}})
	_, err = pv.hostPath()
	require.NoError(t, err)
	assert.True(t, pv.HostPath.IsNull())
	_, err = pv.hostPathType()
	require.NoError(t, err)
	assert.True(t, pv.HostPathType.IsNull())
}

func TestPersistentVolumeSourceDetails(t *testing.T) {
	// Measured: minikube, Kubernetes v1.37.0, 2026-12-03.
	csi := pvWithSource(corev1.PersistentVolumeSource{CSI: &corev1.CSIPersistentVolumeSource{
		Driver: "hostpath.csi.k8s.io", VolumeHandle: "774cb907-eee3-11f1-b6a8-2295c2d57e52",
	}})
	driver, err := csi.csiDriver()
	require.NoError(t, err)
	assert.Equal(t, "hostpath.csi.k8s.io", driver)
	handle, err := csi.csiVolumeHandle()
	require.NoError(t, err)
	assert.Equal(t, "774cb907-eee3-11f1-b6a8-2295c2d57e52", handle)
	_, err = csi.nfsServer()
	require.NoError(t, err)
	assert.True(t, csi.NfsServer.IsNull())
	_, err = csi.localPath()
	require.NoError(t, err)
	assert.True(t, csi.LocalPath.IsNull())

	nfs := pvWithSource(corev1.PersistentVolumeSource{NFS: &corev1.NFSVolumeSource{Server: "nfs.example.com", Path: "/exports/data"}})
	server, err := nfs.nfsServer()
	require.NoError(t, err)
	assert.Equal(t, "nfs.example.com", server)
	path, err := nfs.nfsPath()
	require.NoError(t, err)
	assert.Equal(t, "/exports/data", path)
	_, err = nfs.csiDriver()
	require.NoError(t, err)
	assert.True(t, nfs.CsiDriver.IsNull())
	_, err = nfs.csiVolumeHandle()
	require.NoError(t, err)
	assert.True(t, nfs.CsiVolumeHandle.IsNull())

	local := pvWithSource(corev1.PersistentVolumeSource{Local: &corev1.LocalVolumeSource{Path: "/mnt/disks/ssd1"}})
	lp, err := local.localPath()
	require.NoError(t, err)
	assert.Equal(t, "/mnt/disks/ssd1", lp)
	_, err = local.nfsPath()
	require.NoError(t, err)
	assert.True(t, local.NfsPath.IsNull())
}

func TestClaimRefMatches(t *testing.T) {
	pvc := func(ns, name string, uid types.UID) *corev1.PersistentVolumeClaim {
		return &corev1.PersistentVolumeClaim{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, UID: uid}}
	}
	ref := func(ns, name string, uid types.UID) *corev1.ObjectReference {
		return &corev1.ObjectReference{Namespace: ns, Name: name, UID: uid}
	}
	cases := []struct {
		name string
		ref  *corev1.ObjectReference
		pvc  *corev1.PersistentVolumeClaim
		want bool
	}{
		// Synthetic: the bound claim.
		{"same uid", ref("apps", "data", "u1"), pvc("apps", "data", "u1"), true},
		// Synthetic: a claim recreated with the old name after a Retain volume was released.
		{"recreated claim", ref("apps", "data", "u1"), pvc("apps", "data", "u2"), false},
		// Synthetic: a pre-bound volume, the claimRef has no UID yet.
		{"pre-bound", ref("apps", "data", ""), pvc("apps", "data", "u2"), true},
		// Synthetic: manifests carry no UIDs.
		{"manifest without uids", ref("apps", "data", ""), pvc("apps", "data", ""), true},
		{"claim without uid", ref("apps", "data", "u1"), pvc("apps", "data", ""), true},
		{"other name", ref("apps", "data", ""), pvc("apps", "logs", ""), false},
		{"other namespace", ref("apps", "data", "u1"), pvc("other", "data", "u1"), false},
		{"no claimRef", nil, pvc("apps", "data", "u1"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, claimRefMatches(tc.ref, tc.pvc))
		})
	}
}

// Synthetic: a Released Retain volume whose claim was recreated under the same
// name, a pre-bound volume, and the volume bound to the recreated claim.
func TestPersistentVolumeClaim(t *testing.T) {
	runtime := manifestRuntime(t, manifest.WithManifestFile("testdata/persistentvolume_claims.yaml"), map[string]string{shared.OPTION_NAMESPACE: ""})
	cases := []struct {
		pv        string
		wantClaim string // empty: null
	}{
		{"pv-released", ""},
		{"pv-web", "data-web-0"},
		{"pv-prebound", "data-db-0"},
	}
	for _, tc := range cases {
		t.Run(tc.pv, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.persistentvolume", map[string]*llx.RawData{
				"name": llx.StringData(tc.pv),
			})
			require.NoError(t, err)
			pv := obj.(*mqlK8sPersistentvolume)
			claim := pv.GetClaim()
			require.NoError(t, claim.Error)
			if tc.wantClaim == "" {
				assert.Nil(t, claim.Data)
				assert.NotZero(t, claim.State&plugin.StateIsNull)
				return
			}
			require.NotNil(t, claim.Data)
			assert.Equal(t, tc.wantClaim, claim.Data.Name.Data)
			assert.Equal(t, "apps", claim.Data.Namespace.Data)
		})
	}

	// The released volume still reports the claimRef it kept.
	obj, err := NewResource(runtime, "k8s.persistentvolume", map[string]*llx.RawData{
		"name": llx.StringData("pv-released"),
	})
	require.NoError(t, err)
	name := obj.(*mqlK8sPersistentvolume).GetClaimName()
	require.NoError(t, name.Error)
	assert.Equal(t, "data-web-0", name.Data)
}

// Synthetic: storage_edges.yaml volumes with a registered CSI driver, an
// unregistered one, and a non-CSI source.
func TestPersistentVolumeDriver(t *testing.T) {
	runtime := storageEdgesRuntime(t)
	cases := map[string]string{ // empty: null
		"pv-csi":          "ebs.csi.aws.com",
		"pv-unregistered": "",
		"pv-local":        "",
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			obj, err := NewResource(runtime, "k8s.persistentvolume", map[string]*llx.RawData{"name": llx.StringData(name)})
			require.NoError(t, err)
			d := obj.(*mqlK8sPersistentvolume).GetDriver()
			require.NoError(t, d.Error)
			if want == "" {
				assert.Nil(t, d.Data)
				assert.NotZero(t, d.State&plugin.StateIsNull)
				return
			}
			require.NotNil(t, d.Data)
			assert.Equal(t, want, d.Data.Name.Data)
		})
	}
}
