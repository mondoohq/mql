// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

type mqlK8sPersistentvolumeInternal struct {
	lock sync.Mutex
	obj  *corev1.PersistentVolume
}

func (k *mqlK8s) persistentVolumes() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(corev1.SchemeGroupVersion.WithKind("persistentvolumes")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		pv, ok := resource.(*corev1.PersistentVolume)
		if !ok {
			return nil, errors.New("not a k8s persistentvolume")
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.persistentvolume", map[string]*llx.RawData{
			"id":              llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":             llx.StringData(string(obj.GetUID())),
			"resourceVersion": llx.StringData(obj.GetResourceVersion()),
			"name":            llx.StringData(obj.GetName()),
			"kind":            llx.StringData(objT.GetKind()),
			"created":         creationTimestampData(ts),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sPersistentvolume).obj = pv
		return r, nil
	})
}

func (k *mqlK8sPersistentvolume) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sPersistentvolume) spec() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Spec)
}

func (k *mqlK8sPersistentvolume) status() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Status)
}

func (k *mqlK8sPersistentvolume) id() (string, error) {
	return k.Id.Data, nil
}

func initK8sPersistentvolume(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initResource[*mqlK8sPersistentvolume](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetPersistentVolumes() })
}

func (k *mqlK8sPersistentvolume) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sPersistentvolume) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sPersistentvolume) capacity() (map[string]any, error) {
	out := make(map[string]any, len(k.obj.Spec.Capacity))
	for name, qty := range k.obj.Spec.Capacity {
		out[string(name)] = qty.String()
	}
	return out, nil
}

func (k *mqlK8sPersistentvolume) accessModes() ([]any, error) {
	out := make([]any, len(k.obj.Spec.AccessModes))
	for i, m := range k.obj.Spec.AccessModes {
		out[i] = string(m)
	}
	return out, nil
}

func (k *mqlK8sPersistentvolume) persistentVolumeReclaimPolicy() (string, error) {
	return string(k.obj.Spec.PersistentVolumeReclaimPolicy), nil
}

func (k *mqlK8sPersistentvolume) storageClassName() (string, error) {
	return k.obj.Spec.StorageClassName, nil
}

func (k *mqlK8sPersistentvolume) storageClass() (*mqlK8sStorageclass, error) {
	if k.obj.Spec.StorageClassName == "" {
		k.StorageClass.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(k.MqlRuntime, "k8s.storageclass", map[string]*llx.RawData{
		"name": llx.StringData(k.obj.Spec.StorageClassName),
	})
	if err != nil {
		// A referenced StorageClass can have been deleted. Resolve to null;
		// surface other errors.
		if errors.Is(err, ErrResourceNotFound) {
			k.StorageClass.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return r.(*mqlK8sStorageclass), nil
}

func (k *mqlK8sPersistentvolume) volumeMode() (string, error) {
	if k.obj.Spec.VolumeMode == nil {
		return "Filesystem", nil
	}
	return string(*k.obj.Spec.VolumeMode), nil
}

func (k *mqlK8sPersistentvolume) mountOptions() ([]any, error) {
	return convert.SliceAnyToInterface(k.obj.Spec.MountOptions), nil
}

func (k *mqlK8sPersistentvolume) claimNamespace() (string, error) {
	if k.obj.Spec.ClaimRef == nil {
		k.ClaimNamespace.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return k.obj.Spec.ClaimRef.Namespace, nil
}

func (k *mqlK8sPersistentvolume) claimName() (string, error) {
	if k.obj.Spec.ClaimRef == nil {
		k.ClaimName.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return k.obj.Spec.ClaimRef.Name, nil
}

func (k *mqlK8sPersistentvolume) claim() (*mqlK8sPersistentvolumeclaim, error) {
	if k.obj.Spec.ClaimRef == nil || k.obj.Spec.ClaimRef.Name == "" {
		k.Claim.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(k.MqlRuntime, "k8s.persistentvolumeclaim", map[string]*llx.RawData{
		"name":      llx.StringData(k.obj.Spec.ClaimRef.Name),
		"namespace": llx.StringData(k.obj.Spec.ClaimRef.Namespace),
	})
	if err != nil {
		// A PV with Retain reclaim policy outlives its PVC, so the
		// referenced PVC can already be gone. Resolve to null; surface
		// other errors.
		if errors.Is(err, ErrResourceNotFound) {
			k.Claim.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	pvc := r.(*mqlK8sPersistentvolumeclaim)
	// A Released volume keeps the claimRef of the claim it served. When a
	// claim of the same name is created again, it is a different object and
	// binds another volume.
	if pvc.obj != nil && !claimRefMatches(k.obj.Spec.ClaimRef, pvc.obj) {
		k.Claim.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return pvc, nil
}

// claimRefMatches reports whether a volume's claimRef points at the claim, the
// way the Kubernetes volume binder decides it: same namespace and name, and the
// same UID when both sides carry one. A claimRef without a UID pre-binds the
// volume to whichever claim has that name; manifests usually carry no UIDs.
func claimRefMatches(ref *corev1.ObjectReference, pvc *corev1.PersistentVolumeClaim) bool {
	if ref == nil || pvc == nil {
		return false
	}
	if ref.Name != pvc.Name || ref.Namespace != pvc.Namespace {
		return false
	}
	return ref.UID == "" || pvc.UID == "" || ref.UID == pvc.UID
}

func (k *mqlK8sPersistentvolume) nodeAffinity() (map[string]any, error) {
	return convert.JsonToDict(k.obj.Spec.NodeAffinity)
}

func (k *mqlK8sPersistentvolume) phase() (string, error) {
	return string(k.obj.Status.Phase), nil
}

func (k *mqlK8sPersistentvolume) reason() (string, error) {
	return k.obj.Status.Reason, nil
}

func (k *mqlK8sPersistentvolume) message() (string, error) {
	return k.obj.Status.Message, nil
}

func (k *mqlK8sPersistentvolume) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sPersistentvolume) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

// persistentVolumeSourceType names the populated member of a
// PersistentVolumeSource, by its JSON field name. A volume carries exactly one
// source; an empty string means it declares none.
func persistentVolumeSourceType(ps corev1.PersistentVolumeSource) string {
	switch {
	case ps.CSI != nil:
		return "csi"
	case ps.HostPath != nil:
		return "hostPath"
	case ps.Local != nil:
		return "local"
	case ps.NFS != nil:
		return "nfs"
	case ps.ISCSI != nil:
		return "iscsi"
	case ps.FC != nil:
		return "fc"
	case ps.RBD != nil:
		return "rbd"
	case ps.CephFS != nil:
		return "cephfs"
	case ps.Cinder != nil:
		return "cinder"
	case ps.Glusterfs != nil:
		return "glusterfs"
	case ps.AWSElasticBlockStore != nil:
		return "awsElasticBlockStore"
	case ps.GCEPersistentDisk != nil:
		return "gcePersistentDisk"
	case ps.AzureDisk != nil:
		return "azureDisk"
	case ps.AzureFile != nil:
		return "azureFile"
	case ps.VsphereVolume != nil:
		return "vsphereVolume"
	case ps.FlexVolume != nil:
		return "flexVolume"
	case ps.Flocker != nil:
		return "flocker"
	case ps.Quobyte != nil:
		return "quobyte"
	case ps.PhotonPersistentDisk != nil:
		return "photonPersistentDisk"
	case ps.PortworxVolume != nil:
		return "portworxVolume"
	case ps.ScaleIO != nil:
		return "scaleIO"
	case ps.StorageOS != nil:
		return "storageos"
	}
	return ""
}

func (k *mqlK8sPersistentvolume) sourceType() (string, error) {
	return persistentVolumeSourceType(k.obj.Spec.PersistentVolumeSource), nil
}

func (k *mqlK8sPersistentvolume) hostPath() (string, error) {
	hp := k.obj.Spec.HostPath
	if hp == nil {
		k.HostPath.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return hp.Path, nil
}

func (k *mqlK8sPersistentvolume) hostPathType() (string, error) {
	hp := k.obj.Spec.HostPath
	if hp == nil {
		k.HostPathType.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	if hp.Type == nil {
		return "", nil
	}
	return string(*hp.Type), nil
}

func (k *mqlK8sPersistentvolume) localPath() (string, error) {
	l := k.obj.Spec.Local
	if l == nil {
		k.LocalPath.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return l.Path, nil
}

func (k *mqlK8sPersistentvolume) nfsServer() (string, error) {
	n := k.obj.Spec.NFS
	if n == nil {
		k.NfsServer.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return n.Server, nil
}

func (k *mqlK8sPersistentvolume) nfsPath() (string, error) {
	n := k.obj.Spec.NFS
	if n == nil {
		k.NfsPath.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return n.Path, nil
}

func (k *mqlK8sPersistentvolume) csiDriver() (string, error) {
	c := k.obj.Spec.CSI
	if c == nil {
		k.CsiDriver.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return c.Driver, nil
}

func (k *mqlK8sPersistentvolume) csiVolumeHandle() (string, error) {
	c := k.obj.Spec.CSI
	if c == nil {
		k.CsiVolumeHandle.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return c.VolumeHandle, nil
}

// driver resolves csiDriver to the registered CSIDriver object through a name
// index over the already-fetched driver list.
func (k *mqlK8sPersistentvolume) driver() (*mqlK8sCsiDriver, error) {
	c := k.obj.Spec.CSI
	if c == nil || c.Driver == "" {
		k.Driver.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "csidrivers by name", func() (map[string][]any, error) {
		drivers := root.GetCsiDrivers()
		if drivers.Error != nil {
			return nil, drivers.Error
		}
		return groupBy(drivers.Data, func(d *mqlK8sCsiDriver) []string {
			return []string{d.Name.Data}
		}), nil
	})
	if err != nil {
		return nil, err
	}
	matches := idx[c.Driver]
	if len(matches) == 0 {
		k.Driver.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return matches[0].(*mqlK8sCsiDriver), nil
}

// persistentVolumeCSIDriver and persistentVolumeStorageClass return the key a
// volume is listed under in the per-driver and per-StorageClass indexes.
func persistentVolumeCSIDriver(pv *corev1.PersistentVolume) []string {
	if pv == nil || pv.Spec.CSI == nil || pv.Spec.CSI.Driver == "" {
		return nil
	}
	return []string{pv.Spec.CSI.Driver}
}

func persistentVolumeStorageClass(pv *corev1.PersistentVolume) []string {
	if pv == nil || pv.Spec.StorageClassName == "" {
		return nil
	}
	return []string{pv.Spec.StorageClassName}
}

// persistentVolumesBy returns the already-fetched PersistentVolumes grouped
// under the keys keysOf returns, built once per scan and stored under name.
func persistentVolumesBy(runtime *plugin.Runtime, name string, keysOf func(*corev1.PersistentVolume) []string) (map[string][]any, error) {
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	return cachedIndex(root, name, func() (map[string][]any, error) {
		pvs := root.GetPersistentVolumes()
		if pvs.Error != nil {
			return nil, pvs.Error
		}
		return groupBy(pvs.Data, func(pv *mqlK8sPersistentvolume) []string {
			return keysOf(pv.obj)
		}), nil
	})
}
