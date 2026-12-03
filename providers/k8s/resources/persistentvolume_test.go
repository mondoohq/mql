// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	corev1 "k8s.io/api/core/v1"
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
